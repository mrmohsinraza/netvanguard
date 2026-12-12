"""HTTP/HTTPS redirect chain, security header audit, cookie flags, and tech fingerprinting."""

from __future__ import annotations

from typing import Any

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SECURITY_HEADERS: list[tuple[str, str, str]] = [
    (
        "Strict-Transport-Security",
        "MEDIUM",
        "Enforces HTTPS connections (HSTS); add 'max-age=31536000; includeSubDomains'.",
    ),
    (
        "Content-Security-Policy",
        "MEDIUM",
        "Mitigates XSS and injection risks; define a restrictive CSP policy.",
    ),
    (
        "X-Content-Type-Options",
        "LOW",
        "Prevents MIME-sniffing attacks; set value to 'nosniff'.",
    ),
    (
        "X-Frame-Options",
        "LOW",
        "Helps protect against clickjacking; set 'DENY' or 'SAMEORIGIN'.",
    ),
    (
        "Referrer-Policy",
        "INFO",
        "Controls referrer leakage across origins; e.g. 'strict-origin-when-cross-origin'.",
    ),
    (
        "Permissions-Policy",
        "INFO",
        "Restricts access to browser features/APIs such as camera, microphone, or geolocation.",
    ),
]


def _detect_technologies(headers: dict[str, str], body_snippet: str) -> list[str]:
    """Identify common server/framework indicators from response headers and HTML."""
    found: list[str] = []
    server = headers.get("Server")
    powered_by = headers.get("X-Powered-By")
    aspnet = headers.get("X-AspNet-Version")

    if server:
        found.append(f"Server: {server}")
    if powered_by:
        found.append(f"X-Powered-By: {powered_by}")
    if aspnet:
        found.append(f"ASP.NET: {aspnet}")

    lower_body = body_snippet.lower()
    signatures = {
        "WordPress": "wp-content",
        "Cloudflare": "cf-ray",
        "Next.js": "__next_data__",
        "React": "data-reactroot",
    }
    lower_headers_str = " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
    for name, sig in signatures.items():
        if sig in lower_body or sig in lower_headers_str:
            if name not in found:
                found.append(name)

    return found


def _audit_cookies(raw_set_cookie_list: list[str]) -> list[str]:
    """Check Set-Cookie headers for Secure, HttpOnly, and SameSite attributes."""
    issues: list[str] = []
    for raw_cookie in raw_set_cookie_list:
        cookie_name = raw_cookie.split("=", 1)[0].strip() or "cookie"
        lower_c = raw_cookie.lower()
        missing: list[str] = []
        if "secure" not in lower_c:
            missing.append("Secure")
        if "httponly" not in lower_c:
            missing.append("HttpOnly")
        if "samesite" not in lower_c:
            missing.append("SameSite")
        if missing:
            issues.append(f"{cookie_name} missing {', '.join(missing)}")
    return issues


def audit_web(host: str, timeout: float = 5.0) -> dict[str, Any]:
    """Audit HTTP->HTTPS redirection, security headers, cookies, and public metadata files."""
    user_agent = "Mozilla/5.0 (X11; Linux x86_64) NetVanguard/1.0 SecurityAudit"
    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})

    redirect_chain: list[str] = []
    redirect_summary = "Unable to connect over HTTP/HTTPS"
    redirect_severity = "INFO"

    try:
        http_resp = session.get(f"http://{host}", timeout=timeout, allow_redirects=True, verify=False)
        for hop in http_resp.history:
            loc = hop.headers.get("Location", "")
            redirect_chain.append(f"{hop.status_code} {hop.url} -> {loc}")
        redirect_chain.append(f"{http_resp.status_code} {http_resp.url}")

        if http_resp.url.startswith("https://"):
            redirect_summary = f"HTTP redirects to HTTPS ({len(http_resp.history)} hop(s) -> {http_resp.url})"
            redirect_severity = "PASS"
        else:
            redirect_summary = f"HTTP did not redirect to HTTPS (final URL: {http_resp.url})"
            redirect_severity = "MEDIUM"
    except requests.RequestException:
        redirect_summary = "HTTP port unreachable or timed out"
        redirect_severity = "INFO"

    main_resp = None
    for scheme in ("https", "http"):
        try:
            resp = session.get(f"{scheme}://{host}", timeout=timeout, allow_redirects=True, verify=False)
            main_resp = resp
            break
        except requests.RequestException:
            continue

    headers_report: list[dict[str, str]] = []
    missing_count = 0
    technologies: list[str] = []
    cookie_issues: list[str] = []

    if main_resp is not None:
        resp_headers = dict(main_resp.headers)
        lower_map = {k.lower(): v for k, v in resp_headers.items()}

        for hdr_name, missing_sev, tip in SECURITY_HEADERS:
            val = lower_map.get(hdr_name.lower())
            if val:
                headers_report.append(
                    {
                        "name": hdr_name,
                        "present": True,
                        "severity": "PASS",
                        "detail": f"Present: {val[:85]}",
                    }
                )
            else:
                missing_count += 1
                headers_report.append(
                    {
                        "name": hdr_name,
                        "present": False,
                        "severity": missing_sev,
                        "detail": f"Missing — {tip}",
                    }
                )

        technologies = _detect_technologies(resp_headers, main_resp.text[:4000])

        raw_cookies: list[str] = []
        if hasattr(main_resp.raw, "headers") and hasattr(main_resp.raw.headers, "getlist"):
            raw_cookies = main_resp.raw.headers.getlist("Set-Cookie")
        elif "Set-Cookie" in resp_headers:
            raw_cookies = [resp_headers["Set-Cookie"]]
        cookie_issues = _audit_cookies(raw_cookies)
    else:
        for hdr_name, _, _ in SECURITY_HEADERS:
            headers_report.append(
                {
                    "name": hdr_name,
                    "present": False,
                    "severity": "INFO",
                    "detail": "Endpoint unreachable during web audit",
                }
            )

    base_url = main_resp.url.rstrip("/") if main_resp is not None else f"https://{host}"
    parsed_base = requests.utils.urlparse(base_url)
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}"

    well_known_files: dict[str, int | str] = {}
    for path in ("/robots.txt", "/security.txt", "/.well-known/security.txt"):
        try:
            r = session.get(f"{origin}{path}", timeout=min(timeout, 3.0), allow_redirects=False, verify=False)
            well_known_files[path] = r.status_code
        except requests.RequestException:
            well_known_files[path] = "err"

    return {
        "host": host,
        "redirect_summary": redirect_summary,
        "redirect_severity": redirect_severity,
        "redirect_chain": redirect_chain,
        "headers": headers_report,
        "missing_headers_count": missing_count,
        "technologies": technologies,
        "cookie_issues": cookie_issues,
        "well_known_files": well_known_files,
    }
