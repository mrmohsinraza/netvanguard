# NetVanguard

NetVanguard is a Python command-line and interactive terminal tool for authorized network reconnaissance and web security posture checks. It combines target resolution, DNS and email-security inspection, passive Certificate Transparency discovery, TCP port and banner scanning, TLS certificate inspection, HTTP security-header auditing, and report export in one Rich-powered interface.

> **Authorized use only:** Run NetVanguard against systems you own, local labs, or targets for which you have explicit written permission. Do not use it for unauthorized scanning.

![NetVanguard terminal preview](https://raw.githubusercontent.com/mrmohsinraza/netvanguard/main/screenshots/output.png?v=d1d0d0e56d460a23934711d9195b0605dadd74fa)

## Capabilities

The implementation is organized into focused modules:

- **Target resolution** (`modules/target.py`): normalizes a domain, URL, host, or IP input; resolves IPv4 and IPv6 addresses; attempts reverse DNS; and measures TCP reachability latency.
- **DNS and mail posture** (`modules/dns_enum.py`): queries `A`, `AAAA`, `CNAME`, `MX`, `NS`, `SOA`, and `TXT` records and evaluates SPF and DMARC policy indicators.
- **Passive subdomain discovery** (`modules/subdomains.py`): queries Certificate Transparency results from `crt.sh` and optionally resolves discovered hosts to IPv4 addresses.
- **TCP ports and banners** (`modules/port_scanner.py`): scans the built-in `top20` or `top100` port sets, or a user-supplied list/range, using worker threads and performs limited service/banner inspection.
- **TLS audit** (`modules/tls_audit.py`): inspects the negotiated protocol, cipher, certificate subject and issuer, SANs, and certificate expiration.
- **HTTP and web audit** (`modules/web_audit.py`): follows the HTTP-to-HTTPS redirect path, checks selected security headers, reviews cookie flags, identifies a few exposed technology indicators, and checks common metadata files.
- **Terminal UI and reporting** (`modules/ui.py`, `modules/reporter.py`): renders Rich tables and progress output, calculates a 0–100 posture score, and exports JSON, Markdown, or standalone HTML reports.

## Requirements

- Python 3.10 or newer
- Network access for DNS, Certificate Transparency, and HTTP/TLS checks as applicable to the target

Runtime dependencies are pinned in [`requirements.txt`](requirements.txt): Rich, dnspython, requests, and urllib3.

## Installation

```bash
git clone https://github.com/mrmohsinraza/netvanguard.git
cd netvanguard

python3 -m venv .venv
source .venv/bin/activate       # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Usage

Running the script without a subcommand opens the interactive profile menu:

```bash
python netvanguard.py
```

For scripted use, run the `scan` subcommand with a target. Non-interactive scans require the explicit authorization acknowledgement:

```bash
python netvanguard.py scan example.com --accept-terms
```

### Scan profiles

The `--profile` option selects which checks run:

| Profile | Included checks |
| --- | --- |
| `full` | DNS, passive CT subdomains, TCP ports, TLS, and HTTP/web audit |
| `web` | DNS, TLS, and HTTP/web audit |
| `network` | DNS, TCP ports, and TLS |
| `recon` | DNS, passive CT subdomains, and TCP ports |

Example commands:

```bash
# Use the default full profile and the built-in top-20 ports.
python netvanguard.py scan example.com --profile full --accept-terms

# Scan a custom port list and disable the animated banner.
python netvanguard.py scan 192.0.2.10 \
  --ports 22,80,443,8000-8010 \
  --no-anim \
  --accept-terms

# Export JSON, Markdown, and HTML reports to reports/.
python netvanguard.py scan example.com --export all --accept-terms
```

Available scan options are exposed by:

```bash
python netvanguard.py scan --help
```

## Project structure

```text
.
├── netvanguard.py          # CLI entrypoint and interactive menu
├── modules/
│   ├── target.py           # Input normalization and reachability
│   ├── dns_enum.py         # DNS, SPF, and DMARC checks
│   ├── subdomains.py       # Passive CT subdomain discovery
│   ├── port_scanner.py     # Concurrent TCP scanning and banners
│   ├── tls_audit.py        # TLS and certificate inspection
│   ├── web_audit.py        # HTTP and security-header checks
│   ├── reporter.py         # Scorecard and report exports
│   └── ui.py               # Rich terminal presentation
├── screenshots/output.png  # Terminal preview
├── requirements.txt
├── LICENSE
└── .gitignore
```

## Reports and scope

Reports are written to `reports/` when `--export` is set to `json`, `md`, `html`, `all`, or a comma-separated selection. The scanner uses network requests, DNS queries, TCP connections, TLS handshakes, and passive Certificate Transparency data according to the selected profile and target.

The authorization prompt and `--accept-terms` flag are reminders to stay within an approved scope; they are not a substitute for permission, a written testing agreement, or local law.

## License

NetVanguard is released under the MIT License. See [`LICENSE`](LICENSE) for the full text.
