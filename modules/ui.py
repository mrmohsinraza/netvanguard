"""Terminal UI, smooth ASCII banner animation, tables, and scorecard components."""

from __future__ import annotations

import time
from typing import Any

from rich import box
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()

ASCII_LINES = [
    "  ███╗   ██╗███████╗████████╗██╗   ██╗ █████╗ ███╗   ██╗ ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ ",
    "  ████╗  ██║██╔════╝╚══██╔══╝██║   ██║██╔══██╗████╗  ██║██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗",
    "  ██╔██╗ ██║█████╗     ██║   ██║   ██║███████║██╔██╗ ██║██║  ███╗██║   ██║███████║██████╔╝██║  ██║",
    "  ██║╚██╗██║██╔══╝     ██║   ╚██╗ ██╔╝██╔══██║██║╚██╗██║██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║",
    "  ██║ ╚████║███████╗   ██║    ╚████╔╝ ██║  ██║██║ ╚████║╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝",
    "  ╚═╝  ╚═══╝╚══════╝   ╚═╝     ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ",
]


def severity_badge(level: str) -> Text:
    """Return a styled severity badge."""
    normalized = level.upper().strip()
    styles = {
        "PASS": ("bold black on bright_green", " PASS "),
        "INFO": ("bold white on blue", " INFO "),
        "LOW": ("bold black on bright_yellow", " LOW  "),
        "MEDIUM": ("bold black on dark_orange", " MED  "),
        "HIGH": ("bold white on red", " HIGH "),
    }
    style, label = styles.get(normalized, ("bold white on grey37", f" {normalized[:4]:<4} "))
    return Text(label, style=style)


def play_banner(version: str = "1.0.0", animate: bool = True) -> None:
    """Render the NetVanguard ASCII logo with a smooth, fast sweep animation."""
    subtitle = "[bold cyan]Network & Web Reconnaissance • Attack Surface & Security Posture Suite[/bold cyan]"
    meta = f"[dim]v{version} | Authorized Lab & Permitted Targets Only[/dim]"

    if not animate:
        body = "\n".join(f"[bold bright_cyan]{line}[/bold bright_cyan]" for line in ASCII_LINES)
        panel = Panel(
            f"{body}\n\n{subtitle}\n{meta}",
            border_style="bright_cyan",
            box=box.DOUBLE_EDGE,
            padding=(0, 2),
        )
        console.print(panel)
        return

    step_delay = 0.045
    with Live(console=console, refresh_per_second=30, transient=True) as live:
        for idx in range(1, len(ASCII_LINES) + 1):
            revealed = []
            for line_i, line in enumerate(ASCII_LINES):
                if line_i < idx - 1:
                    revealed.append(f"[bold bright_cyan]{line}[/bold bright_cyan]")
                elif line_i == idx - 1:
                    revealed.append(f"[bold bright_white on blue]{line}[/bold bright_white on blue]")
                else:
                    revealed.append("")
            frame = Panel(
                "\n".join(revealed) + f"\n\n{subtitle}\n{meta}",
                border_style="cyan",
                box=box.DOUBLE_EDGE,
                padding=(0, 2),
            )
            live.update(frame)
            time.sleep(step_delay)

    final_body = "\n".join(f"[bold bright_cyan]{line}[/bold bright_cyan]" for line in ASCII_LINES)
    console.print(
        Panel(
            f"{final_body}\n\n{subtitle}\n{meta}",
            border_style="bright_cyan",
            box=box.DOUBLE_EDGE,
            padding=(0, 2),
        )
    )


def print_legal_notice() -> None:
    """Display the authorized-use notice."""
    console.print(
        Panel(
            "[bold yellow]Authorized Use Notice:[/bold yellow] Run scans only against local labs, "
            "systems you own, or targets with explicit written permission. Unauthorized scanning is prohibited.",
            border_style="yellow",
            box=box.ROUNDED,
        )
    )


def render_target_summary(target_info: dict[str, Any]) -> None:
    """Render normalized target resolution details."""
    table = Table(title="Target Resolution & Reachability", box=box.SIMPLE_HEAVY, border_style="cyan")
    table.add_column("Attribute", style="bold cyan", width=22)
    table.add_column("Value", style="white")

    table.add_row("Raw Input", str(target_info.get("raw_input", "-")))
    table.add_row("Normalized Host", str(target_info.get("host", "-")))
    table.add_row("Primary IPv4", str(target_info.get("ipv4") or "Not resolved"))
    ipv6_list = target_info.get("ipv6_list") or []
    table.add_row("IPv6 Addresses", ", ".join(ipv6_list) if ipv6_list else "None detected")
    table.add_row("Reverse DNS (PTR)", str(target_info.get("ptr") or "No PTR record"))
    latency = target_info.get("latency_ms")
    table.add_row("TCP Reachability", f"{latency:.1f} ms" if latency is not None else "Unreachable / Filtered")
    console.print(table)


def render_dns_results(dns_data: dict[str, Any]) -> None:
    """Render DNS records and email posture checks."""
    table = Table(title="DNS Records & Mail Security Posture", box=box.SIMPLE_HEAVY, border_style="blue")
    table.add_column("Type / Check", style="bold blue", width=20)
    table.add_column("Status", width=8)
    table.add_column("Details", style="white")

    records: dict[str, list[str]] = dns_data.get("records", {})
    for rtype in ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT"]:
        vals = records.get(rtype, [])
        if vals:
            joined = " | ".join(vals[:4]) + (f" (+{len(vals) - 4} more)" if len(vals) > 4 else "")
            table.add_row(rtype, severity_badge("INFO"), joined)
        else:
            table.add_row(rtype, severity_badge("LOW" if rtype in {"A", "NS"} else "INFO"), "No records found")

    spf = dns_data.get("spf", {})
    table.add_row(
        "SPF Policy",
        severity_badge(spf.get("severity", "INFO")),
        spf.get("summary", "Not evaluated"),
    )
    dmarc = dns_data.get("dmarc", {})
    table.add_row(
        "DMARC Policy",
        severity_badge(dmarc.get("severity", "INFO")),
        dmarc.get("summary", "Not evaluated"),
    )
    console.print(table)


def render_subdomains(sub_data: dict[str, Any]) -> None:
    """Render passively discovered subdomains."""
    subs = sub_data.get("subdomains", [])
    source_note = sub_data.get("note", "")
    table = Table(
        title=f"Passive Subdomains (CT Logs) — {len(subs)} Found",
        box=box.SIMPLE_HEAVY,
        border_style="magenta",
    )
    table.add_column("Subdomain", style="bold magenta", width=38)
    table.add_column("Resolved IPv4", style="white", width=20)
    table.add_column("Status", width=8)

    if not subs:
        table.add_row("-", "-", severity_badge("INFO"))
        console.print(table)
        if source_note:
            console.print(f"[dim]{source_note}[/dim]")
        return

    for item in subs[:25]:
        ip = item.get("ip") or "Unresolved"
        sev = "PASS" if item.get("ip") else "INFO"
        table.add_row(item["domain"], ip, severity_badge(sev))

    console.print(table)
    if len(subs) > 25:
        console.print(f"[dim]Showing top 25 of {len(subs)} unique subdomains (full list saved in export).[/dim]")
    if source_note:
        console.print(f"[dim]{source_note}[/dim]")


def render_ports(port_data: dict[str, Any]) -> None:
    """Render open ports and grabbed banners."""
    open_ports = port_data.get("open_ports", [])
    table = Table(
        title=f"TCP Port & Banner Scan ({port_data.get('scanned_count', 0)} Ports Scanned)",
        box=box.SIMPLE_HEAVY,
        border_style="green",
    )
    table.add_column("Port", style="bold green", width=10)
    table.add_column("Service", style="cyan", width=16)
    table.add_column("Risk", width=8)
    table.add_column("Banner / Response", style="white")

    if not open_ports:
        table.add_row("-", "-", severity_badge("PASS"), "No open TCP ports detected in selected scope")
        console.print(table)
        return

    for entry in open_ports:
        table.add_row(
            str(entry["port"]),
            entry.get("service", "unknown"),
            severity_badge(entry.get("severity", "INFO")),
            entry.get("banner") or "-",
        )
    console.print(table)


def render_tls(tls_data: dict[str, Any]) -> None:
    """Render SSL/TLS inspection details."""
    table = Table(title="SSL/TLS Certificate & Cipher Audit", box=box.SIMPLE_HEAVY, border_style="bright_yellow")
    table.add_column("Field", style="bold yellow", width=24)
    table.add_column("Status", width=8)
    table.add_column("Value", style="white")

    if not tls_data.get("reachable"):
        table.add_row("TLS Handshake", severity_badge("MEDIUM"), tls_data.get("error", "TLS endpoint unreachable"))
        console.print(table)
        return

    table.add_row("Protocol Version", severity_badge(tls_data.get("protocol_severity", "INFO")), str(tls_data.get("protocol", "-")))
    cipher = tls_data.get("cipher") or ("-", "-", "-")
    table.add_row("Cipher Suite", severity_badge("INFO"), f"{cipher[0]} ({cipher[1]}, {cipher[2]}-bit)")
    table.add_row("Subject CN", severity_badge("INFO"), str(tls_data.get("subject_cn", "-")))
    table.add_row("Issuer", severity_badge("INFO"), str(tls_data.get("issuer", "-")))
    days_left = tls_data.get("days_remaining")
    expiry_str = f"{tls_data.get('not_after', '-')} ({days_left} days left)" if days_left is not None else "-"
    table.add_row("Expiration", severity_badge(tls_data.get("expiry_severity", "INFO")), expiry_str)
    sans = tls_data.get("sans") or []
    table.add_row("SANs", severity_badge("INFO"), ", ".join(sans[:6]) + (f" (+{len(sans) - 6} more)" if len(sans) > 6 else "") if sans else "None")
    console.print(table)


def render_web_audit(web_data: dict[str, Any]) -> None:
    """Render HTTP redirect chain, security headers, tech stack, and well-known files."""
    summary_table = Table(title="HTTP & Web Security Posture", box=box.SIMPLE_HEAVY, border_style="bright_magenta")
    summary_table.add_column("Check", style="bold magenta", width=26)
    summary_table.add_column("Status", width=8)
    summary_table.add_column("Finding & Guidance", style="white")

    summary_table.add_row(
        "HTTP -> HTTPS Redirect",
        severity_badge(web_data.get("redirect_severity", "INFO")),
        web_data.get("redirect_summary", "Not checked"),
    )

    techs = web_data.get("technologies") or []
    summary_table.add_row(
        "Exposed Tech / Server",
        severity_badge("LOW" if techs else "PASS"),
        ", ".join(techs) if techs else "Minimal server banner disclosure",
    )

    cookies = web_data.get("cookie_issues") or []
    summary_table.add_row(
        "Cookie Flags",
        severity_badge("MEDIUM" if cookies else "PASS"),
        "; ".join(cookies) if cookies else "No obvious missing cookie flags detected",
    )

    files_found = web_data.get("well_known_files") or {}
    found_list = [f"{path} ({code})" for path, code in files_found.items() if code in {200, 204}]
    summary_table.add_row(
        "Metadata Files",
        severity_badge("INFO"),
        ", ".join(found_list) if found_list else "None of robots.txt / security.txt returned HTTP 200",
    )

    for hdr in web_data.get("headers", []):
        summary_table.add_row(
            hdr["name"],
            severity_badge(hdr["severity"]),
            hdr["detail"],
        )

    console.print(summary_table)


def render_scorecard(report: dict[str, Any]) -> None:
    """Render final executive posture scorecard."""
    score = report.get("score", 0)
    if score >= 80:
        grade, color = "A (Strong)", "bright_green"
    elif score >= 60:
        grade, color = "B (Moderate)", "yellow"
    elif score >= 40:
        grade, color = "C (Needs Work)", "dark_orange"
    else:
        grade, color = "D (High Exposure)", "red"

    metrics = report.get("metrics", {})
    body = (
        f"[bold {color}]Security Posture Score: {score} / 100  —  Grade: {grade}[/bold {color}]\n"
        f"[white]Target:[/white] [cyan]{report.get('target', {}).get('host', '-')}[/cyan]  |  "
        f"[white]Profile:[/white] [cyan]{report.get('profile', '-')}[/cyan]  |  "
        f"[white]Duration:[/white] [cyan]{report.get('duration_sec', 0):.2f}s[/cyan]\n"
        f"[white]Open Ports:[/white] [bold]{metrics.get('open_ports', 0)}[/bold]  |  "
        f"[white]Missing Sec Headers:[/white] [bold]{metrics.get('missing_headers', 0)}[/bold]  |  "
        f"[white]Subdomains Found:[/white] [bold]{metrics.get('subdomains', 0)}[/bold]  |  "
        f"[white]TLS Status:[/white] [bold]{metrics.get('tls_status', 'N/A')}[/bold]"
    )
    console.print(
        Panel(
            body,
            title="Executive Scan Scorecard",
            border_style=color,
            box=box.DOUBLE,
            padding=(1, 2),
        )
    )
