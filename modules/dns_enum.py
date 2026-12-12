"""DNS record enumeration and SPF/DMARC email security posture evaluation."""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver


def _query_records(domain: str, rtype: str, timeout: float = 3.0) -> list[str]:
    """Query DNS records of a given type safely."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answers = resolver.resolve(domain, rtype)
        results: list[str] = []
        for rdata in answers:
            text = rdata.to_text().strip('"')
            if text not in results:
                results.append(text)
        return results
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.DNSException,
        OSError,
    ):
        return []


def _evaluate_spf(txt_records: list[str]) -> dict[str, str]:
    """Assess SPF record presence and enforcement strength."""
    spf_records = [r for r in txt_records if "v=spf1" in r.lower()]
    if not spf_records:
        return {
            "present": "false",
            "severity": "MEDIUM",
            "summary": "Missing SPF record — domain may be vulnerable to email spoofing.",
        }
    combined = " ".join(spf_records).lower()
    if "-all" in combined:
        return {
            "present": "true",
            "severity": "PASS",
            "summary": f"Hard fail (-all) configured ({spf_records[0][:90]})",
        }
    if "~all" in combined:
        return {
            "present": "true",
            "severity": "INFO",
            "summary": f"Soft fail (~all) configured ({spf_records[0][:90]})",
        }
    return {
        "present": "true",
        "severity": "LOW",
        "summary": f"Weak/permissive SPF qualifier ({spf_records[0][:90]})",
    }


def _evaluate_dmarc(domain: str, timeout: float = 3.0) -> dict[str, str]:
    """Query _dmarc.<domain> and evaluate DMARC policy strength."""
    dmarc_records = _query_records(f"_dmarc.{domain}", "TXT", timeout=timeout)
    if not dmarc_records:
        return {
            "present": "false",
            "severity": "MEDIUM",
            "summary": "Missing _dmarc TXT record — no DMARC reporting or enforcement.",
        }

    raw_policy = " ".join(dmarc_records)
    lower = raw_policy.lower()
    if "p=reject" in lower:
        return {
            "present": "true",
            "severity": "PASS",
            "summary": f"Strong policy (p=reject) — {raw_policy[:90]}",
        }
    if "p=quarantine" in lower:
        return {
            "present": "true",
            "severity": "PASS",
            "summary": f"Quarantine policy (p=quarantine) — {raw_policy[:90]}",
        }
    if "p=none" in lower:
        return {
            "present": "true",
            "severity": "LOW",
            "summary": f"Monitor-only policy (p=none) — {raw_policy[:90]}",
        }
    return {
        "present": "true",
        "severity": "INFO",
        "summary": raw_policy[:95],
    }


def enumerate_dns(host: str, timeout: float = 3.0, resolve_mail: bool = True) -> dict[str, Any]:
    """Enumerate core DNS records and analyze SPF/DMARC posture."""
    record_types = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT"]
    records: dict[str, list[str]] = {}
    for rtype in record_types:
        records[rtype] = _query_records(host, rtype, timeout=timeout)

    spf = _evaluate_spf(records.get("TXT", []))
    dmarc = _evaluate_dmarc(host, timeout=timeout) if resolve_mail else {
        "present": "unknown",
        "severity": "INFO",
        "summary": "Skipped in lightweight mode",
    }

    return {
        "host": host,
        "records": records,
        "spf": spf,
        "dmarc": dmarc,
    }
