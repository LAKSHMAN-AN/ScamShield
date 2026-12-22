# SCAMSHIELD — Cyber Fraud Intelligence & Protection Platform

> **"Think Before You Click. Stay One Step Ahead."**

### 🌐 Live Demo (24/7 Public URL)
- **Website:** https://scamshield-production-d961e23f.up.railway.app
- **Health Check:** https://scamshield-production-d961e23f.up.railway.app/api/health
- **Register:** https://scamshield-production-d961e23f.up.railway.app/register
- **Hosted On:** Railway (Docker + MySQL, auto-deploys from `main`)

---

SCAMSHIELD is a full-stack cybersecurity web application styled like a modern Security Operations Center (SOC) SaaS platform. Built with **Java 21, Spring Boot 3.3, Spring Security (JWT + BCrypt + RBAC), MySQL, Flyway, ZXing, Apache PDFBox, Bootstrap 5, and Chart.js**, it helps everyday users inspect suspicious URLs, SMS messages, emails, and QR codes **safely without ever visiting or executing malicious destinations**.

---

## Key Features

- **Advanced URL Threat Intelligence Scanner** — 10+ explainable heuristic checks (domain extraction, IP-based hosts, URL shorteners, `@` authority masking, Punycode/homograph detection, percent-encoding, subdomain depth, high-risk TLDs, brand impersonation, HTTP vs HTTPS, open-redirect params) plus optional **VirusTotal** / **Google Safe Browsing** integration.
- **Smart SMS Scam Detector** — Identifies fake bank/KYC threats, OTP scams, lottery lures, fake job offers, UPI payment fraud, remote-access app traps, and shortened links with inline keyword highlighting.
- **Email Phishing Detector** — Detects free-email brand impersonation, urgency pressure, credential/payment requests, risky attachment filename mentions (transparently text-only), and safely analyzes embedded URLs.
- **QR Code Security Scanner** — Magic-byte validated image upload + offline **ZXing** decoding supporting URLs, UPI payment URIs, Wi-Fi configs, action shortcuts, and plain text.
- **"Why Is This Dangerous?" Explainer** — Signature 5-point plain-English educational panel attached to every scan result and PDF report.
- **SOC Dashboard & Threat Intelligence Center** — Live Chart.js visualizations powered solely by real MySQL scan records, plus honest external API provider configuration status (never fabricated live feeds).
- **Scan History & Branded PDF Reports** — Full search, type/risk/date filtering, detail modal, delete confirmation, and instant **Apache PDFBox** report export.
- **Authentication, Profile & Admin Control Center** — Stateless JWT auth, BCrypt (cost 12), role-based access control (`ROLE_USER` / `ROLE_ADMIN`), rate limiting, security headers + CSP, and immutable audit logs.
- **macOS Persistent Server & LaunchAgent** — Runs independently of Antigravity/terminal windows via `scripts/start.sh` and optional login auto-start (`~/Library/LaunchAgents/com.scamshield.server.plist`) with automatic crash recovery and MySQL readiness checks.

---

## Quick Start (macOS)

1. **Configure Environment**
   ```bash
   cp .env.example .env
   # Edit .env and set DB_PASSWORD and JWT_SECRET (openssl rand -base64 48)
   ```
2. **Initialize MySQL Database** (only once)
   ```bash
   mysql -u root < db/setup-mysql.sql
   ```
3. **Build & Start SCAMSHIELD**
   ```bash
   ./scripts/start.sh --rebuild
   ```
4. **Open in Browser**
   - Application: `http://localhost:8088`
   - Health Check: `http://localhost:8088/api/health`

5. **Lifecycle Commands**
   ```bash
   ./scripts/status.sh                  # Check PID, LaunchAgent, MySQL & live health JSON
   ./scripts/restart.sh                 # Graceful stop + start
   ./scripts/stop.sh                    # Graceful shutdown
   ./scripts/install-launchagent.sh     # Auto-start at macOS login + crash restart
   ./scripts/uninstall-launchagent.sh   # Disable auto-start and stop service
   ./scripts/backup-db.sh               # Timestamped mysqldump backup to backups/
   ./scripts/restore-db.sh <file.sql>   # Restore from backup
   ```

> **Honest Localhost Availability Note:** When installed via LaunchAgent, SCAMSHIELD runs continuously in the background while your Mac is powered on and logged in — independent of Antigravity or any terminal window. It is not reachable when the Mac is switched off, asleep, or stopped manually.

---

## 14 Working Pages

| Route | Page |
|---|---|
| `/` | Premium Landing Page |
| `/login` | Sign In |
| `/register` | Registration with Password Strength Meter |
| `/dashboard` | User SOC Dashboard (Chart.js + KPIs + Awareness Score) |
| `/url-scanner` | URL Threat Intelligence Scanner |
| `/sms-detector` | Smart SMS Scam Detector |
| `/email-detector` | Email Phishing Detector |
| `/qr-scanner` | QR Code Security Scanner (ZXing) |
| `/threat-intel` | Threat Intelligence Center |
| `/history` | Scan History (Search / Filters / Modal / Delete) |
| `/reports` | Generated PDF Reports |
| `/profile` | User Profile & Password Change |
| `/admin` | Admin Control Center (`ROLE_ADMIN`) |
| `/about` | About & Security Awareness Center |

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System design, ER schema, risk scoring rubric, security controls
- [docs/API.md](docs/API.md) — Complete REST API reference
- [docs/INSTALLATION.md](docs/INSTALLATION.md) — Beginner macOS setup guide & external API key configuration
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — Fixes for ports, MySQL, connection refused & startup issues

---

## Resume-Ready Project Description

> **SCAMSHIELD — Full-Stack Cyber Fraud Intelligence Platform** *(Java 21, Spring Boot, Spring Security/JWT, MySQL, Flyway, ZXing, Apache PDFBox, Chart.js, macOS launchd)*
> - Engineered a layered Spring Boot 3.3 REST API and responsive 14-page SOC dashboard that analyzes URLs, SMS, emails, and QR codes offline using explainable heuristic scoring without visiting suspicious destinations.
> - Implemented stateless JWT authentication, BCrypt password hashing, RBAC (`USER`/`ADMIN`), per-IP rate limiting, magic-byte file upload validation, Flyway schema migrations, and security audit logging.
> - Built offline QR code decoding with ZXing, branded PDF incident report generation with Apache PDFBox, optional VirusTotal/Google Safe Browsing integration, and resilient frontend reconnection monitoring.
> - Automated macOS background deployment via `launchd` LaunchAgent, PID/health-gated lifecycle scripts, and MySQL backup/restore utilities; verified core engines with JUnit 5 and Mockito tests.
