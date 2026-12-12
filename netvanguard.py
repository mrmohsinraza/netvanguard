"""NetVanguard CLI and Interactive TUI entrypoint."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
import time
from typing import Any

from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Confirm, Prompt

from modules import __version__
from modules.dns_enum import enumerate_dns
from modules.port_scanner import parse_ports, scan_ports
from modules.reporter import compute_scorecard, export_reports
from modules.subdomains import discover_subdomains
from modules.target import inspect_target
from modules.tls_audit import audit_tls
from modules.ui import (
    console,
    play_banner,
    print_legal_notice,
    render_dns_results,
    render_ports,
    render_scorecard,
    render_subdomains,
    render_target_summary,
    render_tls,
    render_web_audit,
)
from modules.web_audit import audit_web

PROFILE_MODULES: dict[str, set[str]] = {
    "full": {"dns", "subdomains", "ports", "tls", "web"},
    "web": {"dns", "tls", "web"},
    "network": {"dns", "ports", "tls"},
    "recon": {"dns", "subdomains", "ports"},
}


def _confirm_authorization(accept_terms: bool, interactive: bool) -> bool:
    """Verify user acknowledgment of authorized/lab scanning scope."""
    if accept_terms:
        return True
    if not interactive and not sys.stdin.isatty():
        console.print("[bold red]Error:[/bold red] Pass --accept-terms in non-interactive mode.")
        return False
    return Confirm.ask(
        "[bold yellow]Confirm you have authorization or are testing a local/lab target[/bold yellow]",
        default=False,
    )


def run_scan(
    raw_target: str,
    profile: str = "full",
    ports_spec: str = "top20",
    threads: int = 50,
    timeout: float = 2.5,
    export_mode: str = "none",
    animate: bool = True,
    accept_terms: bool = False,
    interactive: bool = False,
) -> dict[str, Any] | None:
    """Execute selected reconnaissance and posture modules against a target."""
    play_banner(version=__version__, animate=animate)
    print_legal_notice()

    if not _confirm_authorization(accept_terms=accept_terms, interactive=interactive):
        console.print("[red]Scan cancelled.[/red]")
        return None

    try:
        port_list = parse_ports(ports_spec)
    except ValueError as exc:
        console.print(f"[bold red]Invalid --ports value:[/bold red] {exc}")
        return None

    active_mods = PROFILE_MODULES.get(profile.lower(), PROFILE_MODULES["full"])
    start_time = time.perf_counter()
    now_utc = dt.datetime.now(dt.timezone.utc)

    report: dict[str, Any] = {
        "tool": "NetVanguard",
        "version": __version__,
        "profile": profile.lower(),
        "timestamp_utc": now_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "stamp_file": now_utc.strftime("%Y%m%d_%H%M%S"),
        "target": {},
        "dns": None,
        "subdomains": None,
        "ports": None,
        "tls": None,
        "web": None,
        "duration_sec": 0.0,
        "score": 0,
        "metrics": {},
    }

    with Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(bar_width=28),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        t_target = progress.add_task("Target Resolution", total=1)
        try:
            target_info = inspect_target(raw_target, timeout=timeout)
        except ValueError as exc:
            console.print(f"[bold red]Target Error:[/bold red] {exc}")
            return None
        report["target"] = target_info
        progress.advance(t_target)

        host = target_info["host"]

        if "dns" in active_mods:
            t_dns = progress.add_task("DNS & Mail Audit", total=1)
            report["dns"] = enumerate_dns(host, timeout=max(timeout, 2.5))
            progress.advance(t_dns)

        if "subdomains" in active_mods:
            t_sub = progress.add_task("CT Subdomains", total=1)
            report["subdomains"] = discover_subdomains(host, timeout=max(timeout * 3.0, 7.0))
            progress.advance(t_sub)

        if "ports" in active_mods:
            scan_host = target_info.get("ipv4") or host
            t_ports = progress.add_task(f"TCP Ports ({len(port_list)})", total=len(port_list))
            report["ports"] = scan_ports(
                scan_host,
                ports=port_list,
                threads=threads,
                timeout=min(timeout, 2.0),
                progress_callback=lambda: progress.advance(t_ports),
            )

        if "tls" in active_mods:
            t_tls = progress.add_task("SSL/TLS Audit", total=1)
            report["tls"] = audit_tls(host, port=443, timeout=max(timeout, 3.5))
            progress.advance(t_tls)

        if "web" in active_mods:
            t_web = progress.add_task("HTTP & Headers", total=1)
            report["web"] = audit_web(host, timeout=max(timeout * 2.0, 5.0))
            progress.advance(t_web)

    report["duration_sec"] = time.perf_counter() - start_time
    score, metrics = compute_scorecard(report)
    report["score"] = score
    report["metrics"] = metrics

    console.print()
    render_target_summary(report["target"])
    if report["dns"]:
        render_dns_results(report["dns"])
    if report["subdomains"]:
        render_subdomains(report["subdomains"])
    if report["ports"]:
        render_ports(report["ports"])
    if report["tls"]:
        render_tls(report["tls"])
    if report["web"]:
        render_web_audit(report["web"])
    render_scorecard(report)

    saved_files = export_reports(report, export_mode=export_mode)
    if saved_files:
        console.print("[bold green]Saved Reports:[/bold green]")
        for path in saved_files:
            console.print(f"  • {path}")

    return report


def interactive_menu() -> None:
    """Launch a clean interactive menu when no subcommand is provided."""
    play_banner(version=__version__, animate=True)
    print_legal_notice()

    console.print(
        "\n[bold cyan]Select Scan Profile:[/bold cyan]\n"
        "  [1] Full Suite (DNS, CT Subdomains, TCP Ports, TLS, HTTP/Headers)\n"
        "  [2] Web & TLS Posture (DNS, TLS Certificate, HTTP Headers & Redirects)\n"
        "  [3] Network & Ports (DNS, Multi-Threaded TCP Ports & Banners, TLS)\n"
        "  [4] Recon & Subdomains (DNS, Passive CT Subdomains, TCP Ports)\n"
        "  [0] Exit\n"
    )
    choice = Prompt.ask("Choose option", choices=["0", "1", "2", "3", "4"], default="1")
    if choice == "0":
        return

    profile_map = {"1": "full", "2": "web", "3": "network", "4": "recon"}
    profile = profile_map[choice]
    target = Prompt.ask("Enter target domain or IP (e.g. scanme.nmap.org)")
    ports_spec = Prompt.ask("Ports preset or list", default="top20")
    export_mode = Prompt.ask("Export format", choices=["none", "json", "md", "html", "all"], default="html")

    run_scan(
        raw_target=target,
        profile=profile,
        ports_spec=ports_spec,
        threads=50,
        timeout=2.5,
        export_mode=export_mode,
        animate=False,
        accept_terms=False,
        interactive=True,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="netvanguard",
        description="NetVanguard — Network & Web Reconnaissance, Attack Surface & Security Posture CLI",
    )
    parser.add_argument("--version", action="version", version=f"NetVanguard {__version__}")

    subparsers = parser.add_subparsers(dest="command")
    scan_p = subparsers.add_parser("scan", help="Run a reconnaissance and posture audit against a target")
    scan_p.add_argument("target", help="Target domain, URL, or IP address")
    scan_p.add_argument(
        "--profile",
        choices=list(PROFILE_MODULES.keys()),
        default="full",
        help="Scan profile (default: full)",
    )
    scan_p.add_argument(
        "--ports",
        default="top20",
        help="Port preset ('top20', 'top100') or custom list/range like '22,80,443,8000-8010'",
    )
    scan_p.add_argument("--threads", type=int, default=50, help="Concurrent worker threads (default: 50)")
    scan_p.add_argument("--timeout", type=float, default=2.5, help="Socket/request timeout in seconds (default: 2.5)")
    scan_p.add_argument(
        "--export",
        default="none",
        help="Export format: none, json, md, html, all, or comma-separated (default: none)",
    )
    scan_p.add_argument("--no-anim", action="store_true", help="Disable startup banner animation")
    scan_p.add_argument("--accept-terms", action="store_true", help="Confirm authorized/lab target scope")

    return parser


def main() -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args()

    if args.command is None:
        interactive_menu()
        return 0

    if args.command == "scan":
        result = run_scan(
            raw_target=args.target,
            profile=args.profile,
            ports_spec=args.ports,
            threads=max(1, args.threads),
            timeout=max(0.5, args.timeout),
            export_mode=args.export,
            animate=not args.no_anim,
            accept_terms=args.accept_terms,
            interactive=False,
        )
        return 0 if result is not None else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
