"""SSL/TLS certificate inspection, protocol check, and expiration audit."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
from typing import Any


def _extract_common_name(rdns_tuple: tuple[tuple[tuple[str, str], ...], ...]) -> str:
    """Extract Common Name (CN) from an X.509 name tuple."""
    for group in rdns_tuple:
        for key, val in group:
            if key.lower() == "commonname":
                return val
    return "-"


def audit_tls(host: str, port: int = 443, timeout: float = 4.0) -> dict[str, Any]:
    """Perform a TLS handshake and inspect certificate metadata and validity."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                protocol = tls_sock.version() or "Unknown"
                cipher = tls_sock.cipher() or ("Unknown", "Unknown", 0)
                cert_bin = tls_sock.getpeercert(binary_form=True)

        parsed_cert: dict[str, Any] = {}
        try:
            info_ctx = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=timeout) as sock2:
                with info_ctx.wrap_socket(sock2, server_hostname=host) as tls_sock2:
                    parsed_cert = tls_sock2.getpeercert() or {}
        except Exception:
            parsed_cert = {}

        subject = _extract_common_name(parsed_cert.get("subject", ()))
        issuer = _extract_common_name(parsed_cert.get("issuer", ()))
        sans = [
            entry[1]
            for entry in parsed_cert.get("subjectAltName", ())
            if isinstance(entry, (list, tuple)) and len(entry) >= 2
        ]
        not_after_str = parsed_cert.get("notAfter")
        days_remaining: int | None = None
        expiry_severity = "INFO"

        if not_after_str:
            try:
                exp_dt = dt.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=dt.timezone.utc
                )
                now_dt = dt.datetime.now(dt.timezone.utc)
                days_remaining = (exp_dt - now_dt).days
                if days_remaining < 0:
                    expiry_severity = "HIGH"
                elif days_remaining < 30:
                    expiry_severity = "MEDIUM"
                else:
                    expiry_severity = "PASS"
            except ValueError:
                days_remaining = None

        proto_lower = protocol.lower()
        if "tlsv1.3" in proto_lower or "tlsv1.2" in proto_lower:
            protocol_severity = "PASS"
        elif "tlsv1.1" in proto_lower or "tlsv1" in proto_lower or "ssl" in proto_lower:
            protocol_severity = "HIGH"
        else:
            protocol_severity = "INFO"

        return {
            "reachable": True,
            "host": host,
            "port": port,
            "protocol": protocol,
            "protocol_severity": protocol_severity,
            "cipher": cipher,
            "subject_cn": subject,
            "issuer": issuer,
            "sans": sans,
            "not_after": not_after_str or "-",
            "days_remaining": days_remaining,
            "expiry_severity": expiry_severity,
            "has_cert_bytes": bool(cert_bin),
        }
    except OSError as exc:
        return {
            "reachable": False,
            "host": host,
            "port": port,
            "error": f"TLS connection failed ({type(exc).__name__}: {exc})",
            "protocol_severity": "MEDIUM",
            "expiry_severity": "INFO",
        }
