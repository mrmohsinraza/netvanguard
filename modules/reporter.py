"""Export scan reports in JSON, Markdown, and standalone dark-mode HTML formats."""

from __future__ import annotations

import html as html_lib
import json
from pathlib import Path
from typing import Any


def compute_scorecard(report: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Calculate a 0-100 posture score and summary metrics."""
    score = 100

    dns = report.get("dns") or {}
    if dns:
        if dns.get("spf", {}).get("severity") in {"MEDIUM", "LOW"}:
            score -= 8
        if dns.get("dmarc", {}).get("severity") in {"MEDIUM", "LOW"}:
            score -= 10

    ports = report.get("ports") or {}
    open_ports = ports.get("open_ports") or []
    high_risk_ports = [p for p in open_ports if p.get("severity") == "MEDIUM"]
    score -= min(24, len(high_risk_ports) * 6)

    tls = report.get("tls") or {}
    tls_status = "N/A"
    if tls:
        if not tls.get("reachable"):
            tls_status = "No TLS"
            score -= 12
        else:
            days = tls.get("days_remaining")
            if tls.get("protocol_severity") == "HIGH":
                score -= 15
            if isinstance(days, int) and days < 0:
                score -= 20
                tls_status = "Expired"
            elif isinstance(days, int) and days < 30:
                score -= 8
                tls_status = f"Expiring ({days}d)"
            else:
                tls_status = f"Valid ({tls.get('protocol', 'TLS')})"

    web = report.get("web") or {}
    missing_headers = int(web.get("missing_headers_count", 0)) if web else 0
    if web:
        if web.get("redirect_severity") == "MEDIUM":
            score -= 10
        for hdr in web.get("headers", []):
            if not hdr.get("present"):
                sev = hdr.get("severity", "INFO")
                if sev == "MEDIUM":
                    score -= 5
                elif sev == "LOW":
                    score -= 3
        if web.get("cookie_issues"):
            score -= 5

    clamped_score = max(0, min(100, score))
    subs_count = (report.get("subdomains") or {}).get("count", 0)

    metrics = {
        "open_ports": len(open_ports),
        "missing_headers": missing_headers,
        "subdomains": subs_count,
        "tls_status": tls_status,
    }
    return clamped_score, metrics


def _build_markdown(report: dict[str, Any]) -> str:
    """Render a clean Markdown security report."""
    target = report.get("target", {})
    host = target.get("host", "unknown")
    lines: list[str] = [
        f"# NetVanguard Security Audit Report — `{host}`",
        "",
        f"- **Generated (UTC):** {report.get('timestamp_utc', '-')}",
        f"- **Scan Profile:** `{report.get('profile', '-')}`",
        f"- **Posture Score:** **{report.get('score', 0)} / 100**",
        f"- **Duration:** {report.get('duration_sec', 0):.2f}s",
        "",
        "## Target Resolution",
        f"- **Host:** `{host}`",
        f"- **IPv4:** `{target.get('ipv4') or 'N/A'}`",
        f"- **IPv6:** `{', '.join(target.get('ipv6_list') or []) or 'N/A'}`",
        f"- **Reverse DNS (PTR):** `{target.get('ptr') or 'N/A'}`",
        "",
    ]

    if report.get("dns"):
        dns = report["dns"]
        lines.extend(
            [
                "## DNS & Email Posture",
                f"- **SPF:** {dns.get('spf', {}).get('summary', '-')}",
                f"- **DMARC:** {dns.get('dmarc', {}).get('summary', '-')}",
                "",
            ]
        )

    if report.get("subdomains"):
        subs = report["subdomains"].get("subdomains", [])
        lines.extend(["## Passive Subdomains", f"Total discovered: **{len(subs)}**", ""])
        for s in subs[:50]:
            lines.append(f"- `{s['domain']}` ({s.get('ip') or 'unresolved'})")
        lines.append("")

    if report.get("ports"):
        open_p = report["ports"].get("open_ports", [])
        lines.extend(["## Open TCP Ports", ""])
        if not open_p:
            lines.append("- No open ports detected in scanned range.")
        else:
            for item in open_p:
                banner_part = f" — `{item['banner']}`" if item.get("banner") else ""
                lines.append(f"- **Port {item['port']}/tcp** ({item.get('service', 'unknown')}){banner_part}")
        lines.append("")

    if report.get("tls"):
        tls = report["tls"]
        lines.extend(
            [
                "## SSL/TLS Audit",
                f"- **Reachable:** {tls.get('reachable')}",
                f"- **Protocol:** {tls.get('protocol', 'N/A')}",
                f"- **Subject CN:** {tls.get('subject_cn', 'N/A')}",
                f"- **Issuer:** {tls.get('issuer', 'N/A')}",
                f"- **Expires:** {tls.get('not_after', 'N/A')} ({tls.get('days_remaining', 'N/A')} days left)",
                "",
            ]
        )

    if report.get("web"):
        web = report["web"]
        lines.extend(
            [
                "## HTTP & Security Headers",
                f"- **Redirect Check:** {web.get('redirect_summary', '-')}",
                "",
            ]
        )
        for h in web.get("headers", []):
            lines.append(f"- **[{h['severity']}] {h['name']}:** {h['detail']}")
        lines.append("")

    return "\n".join(lines)


def _build_html(report: dict[str, Any]) -> str:
    """Render a self-contained dark-mode HTML dashboard report."""
    esc = html_lib.escape
    host = esc(str(report.get("target", {}).get("host", "target")))
    score = int(report.get("score", 0))
    metrics = report.get("metrics", {})
    ts = esc(str(report.get("timestamp_utc", "")))

    header_rows = ""
    for h in (report.get("web") or {}).get("headers", []):
        sev = esc(str(h.get("severity", "INFO")))
        header_rows += (
            f"<tr><td><code>{esc(str(h.get('name', '')))}</code></td>"
            f"<td><span class='badge {sev.lower()}'>{sev}</span></td>"
            f"<td>{esc(str(h.get('detail', '')))}</td></tr>\n"
        )

    port_rows = ""
    for p in (report.get("ports") or {}).get("open_ports", []):
        sev = esc(str(p.get("severity", "INFO")))
        port_rows += (
            f"<tr><td><strong>{p.get('port')}/tcp</strong></td>"
            f"<td>{esc(str(p.get('service', 'unknown')))}</td>"
            f"<td><span class='badge {sev.lower()}'>{sev}</span></td>"
            f"<td><code>{esc(str(p.get('banner') or '-'))}</code></td></tr>\n"
        )
    if not port_rows:
        port_rows = "<tr><td colspan='4'>No open TCP ports in selected scope.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>NetVanguard Report — {host}</title>
<style>
  body {{ font-family: Inter, Segoe UI, Arial, sans-serif; background: #0b101b; color: #e6edf7; margin: 0; padding: 28px; }}
  .container {{ max-width: 1040px; margin: 0 auto; }}
  .top {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e2a42; padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 24px; color: #38bdf8; }}
  .meta {{ color: #94a3b8; font-size: 13px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 26px; }}
  .card {{ background: #121a2b; border: 1px solid #1f2d47; border-radius: 10px; padding: 16px; }}
  .card .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 6px; color: #f8fafc; }}
  h2 {{ font-size: 17px; color: #7dd3fc; margin: 26px 0 10px; }}
  table {{ width: 100%; border-collapse: collapse; background: #121a2b; border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid #1e2a42; font-size: 13px; }}
  th {{ background: #172238; color: #cbd5e1; }}
  code {{ color: #a5f3fc; }}
  .badge {{ padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; }}
  .pass {{ background: #14532d; color: #86efac; }}
  .info {{ background: #1e3a8a; color: #93c5fd; }}
  .low {{ background: #713f12; color: #fde047; }}
  .medium {{ background: #7c2d12; color: #fdba74; }}
  .high {{ background: #7f1d1d; color: #fca5a5; }}
</style>
</head>
<body>
<div class="container">
  <div class="top">
    <div>
      <h1>NetVanguard Posture Report — {host}</h1>
      <div class="meta">Generated (UTC): {ts} • Profile: {esc(str(report.get('profile', 'full')))}</div>
    </div>
    <div class="card" style="padding: 10px 18px; margin: 0;">
      <div class="label">Score</div>
      <div class="val" style="color: #38bdf8;">{score}/100</div>
    </div>
  </div>
  <div class="grid">
    <div class="card"><div class="label">Open Ports</div><div class="val">{metrics.get('open_ports', 0)}</div></div>
    <div class="card"><div class="label">Missing Headers</div><div class="val">{metrics.get('missing_headers', 0)}</div></div>
    <div class="card"><div class="label">Subdomains</div><div class="val">{metrics.get('subdomains', 0)}</div></div>
    <div class="card"><div class="label">TLS Status</div><div class="val" style="font-size:17px;">{esc(str(metrics.get('tls_status', 'N/A')))}</div></div>
  </div>
  <h2>TCP Ports & Banners</h2>
  <table><thead><tr><th>Port</th><th>Service</th><th>Severity</th><th>Banner</th></tr></thead><tbody>{port_rows}</tbody></table>
  <h2>HTTP Security Headers</h2>
  <table><thead><tr><th>Header</th><th>Status</th><th>Details</th></tr></thead><tbody>{header_rows}</tbody></table>
</div>
</body>
</html>
"""


def export_reports(report: dict[str, Any], export_mode: str, output_dir: str = "reports") -> list[Path]:
    """Write requested export formats (json, md, html, all, none) to output_dir."""
    mode = export_mode.strip().lower()
    if mode in {"", "none"}:
        return []

    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    host_slug = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in str(report.get("target", {}).get("host", "target")))
    stamp = str(report.get("stamp_file", "scan"))
    prefix = f"{host_slug}_{stamp}"

    formats = ["json", "md", "html"] if mode == "all" else [f.strip() for f in mode.split(",") if f.strip()]
    saved: list[Path] = []

    for fmt in formats:
        if fmt == "json":
            fp = out_path / f"{prefix}.json"
            fp.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
            saved.append(fp)
        elif fmt == "md":
            fp = out_path / f"{prefix}.md"
            fp.write_text(_build_markdown(report), encoding="utf-8")
            saved.append(fp)
        elif fmt == "html":
            fp = out_path / f"{prefix}.html"
            fp.write_text(_build_html(report), encoding="utf-8")
            saved.append(fp)

    return saved
