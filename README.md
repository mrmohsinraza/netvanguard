# <div align="center">

# 

# \# 🛡️ NETVANGUARD (`netvanguard`)

# 

# \*\*Modular Network \& Web Reconnaissance • Attack Surface \& Security Posture CLI Suite\*\*

# 

# \[!\[Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge\&logo=python\&logoColor=white)](https://www.python.org/)

# \[!\[Terminal UI](https://img.shields.io/badge/Terminal%20UI-Rich-FFAA00?style=for-the-badge)](https://github.com/Textualize/rich)

# \[!\[Author](https://img.shields.io/badge/Author-@MrMohsinRaza-00B4D8?style=for-the-badge\&logo=github)](https://github.com/MrMohsinRaza)

# \[!\[License](https://img.shields.io/badge/License-MIT-00C853?style=for-the-badge)](LICENSE)

# 

# \*Built for cybersecurity learners, networking explorers, SOC/offensive security enthusiasts, and authorized lab or bug bounty workflows.\*

# 

# </div>

# 

# \---

# 

# \## 📸 Terminal Preview

# 

# Scroll down to see a live snapshot of \*\*NetVanguard\*\* in action:

# 

# !\[NetVanguard Terminal Output](screenshots/output.png)

# 

# \---

# 

# \## ⚡ What NetVanguard Does

# 

# NetVanguard combines networking reconnaissance, DNS/email posture analysis, passive Certificate Transparency discovery, multi-threaded port \& banner inspection, SSL/TLS auditing, and HTTP security header checks into a clean terminal dashboard with a \*\*0–100 Security Posture Scorecard\*\*.

# 

# | Module / Capability | What It Checks \& Produces | Why It Matters |

# | :--- | :--- | :--- |

# | \*\*🎯 Target Resolution\*\* | Normalizes URLs/hosts, resolves \*\*IPv4 / IPv6\*\*, checks Reverse DNS (`PTR`), and measures TCP latency. | Establishes host reachability, addressing, and network baseline quickly. |

# | \*\*🌐 DNS \& Mail Posture\*\* | Enumerates `A`, `AAAA`, `CNAME`, `MX`, `NS`, `SOA`, and `TXT` records; evaluates \*\*SPF\*\* and \*\*DMARC\*\* policies. | Reveals DNS footprint and checks email spoofing/enforcement posture. |

# | \*\*🔎 CT Subdomains\*\* | Passively queries Certificate Transparency (`crt.sh`) logs and resolves live IPv4 addresses for discovered hosts. | Maps external subdomains quietly without noisy active brute-forcing. |

# | \*\*🔌 TCP Ports \& Banners\*\* | Scans `top20`, `top100`, or custom port ranges using worker threads and grabs service banners. | Identifies exposed services (`80`, `443`, `8080`, etc.) and software banners. |

# | \*\*🔐 SSL/TLS Audit\*\* | Inspects TLS protocol version, cipher suite, Subject/Issuer, SANs, and certificate expiration days. | Flags outdated TLS protocols or expiring/invalid certificates. |

# | \*\*🛡️ HTTP \& Web Audit\*\* | Traces HTTP-to-HTTPS redirects, audits security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), checks cookie flags, and inspects `robots.txt` / `security.txt`. | Highlights web hardening gaps and browser defense posture clearly. |

# | \*\*📊 Reports \& Scorecard\*\* | Computes a \*\*0–100\*\* posture grade (`A`–`D`) and exports \*\*JSON\*\*, \*\*Markdown\*\*, and \*\*Dark-Mode HTML\*\* reports into `reports/`. | Makes findings easy to review, save, and present. |

# 

# \---

# 

# \## 🧭 Scan Profiles

# 

# \* \*\*`\[1]` Full Suite (`--profile full`):\*\* Runs DNS, CT Subdomains, TCP Ports, TLS, and HTTP/Headers for a complete audit.

# \* \*\*`\[2]` Web \& TLS Posture (`--profile web`):\*\* Focuses on DNS, TLS certificates, redirects, security headers, and cookies.

# \* \*\*`\[3]` Network \& Ports (`--profile network`):\*\* Focuses on DNS, multi-threaded TCP port/banner scanning, and TLS.

# \* \*\*`\[4]` Recon \& Subdomains (`--profile recon`):\*\* Focuses on DNS, passive CT subdomain discovery, and TCP ports.

# 

# \---

# 

# \## 🚀 Quick Start

# 

# ```bash

# git clone \[https://github.com/MrMohsinRaza/netvanguard.git](https://github.com/MrMohsinRaza/netvanguard.git)

# cd netvanguard

# python3 -m venv .venv

# source .venv/bin/activate   # Windows: .venv\\Scripts\\activate

# pip install -r requirements.txt

