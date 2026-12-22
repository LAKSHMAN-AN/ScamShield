# SCAMSHIELD Installation Guide (macOS)

## Prerequisites
- **macOS** (Apple Silicon or Intel)
- **Java 21+** (JDK 22 is already installed at `/Library/Java/JavaVirtualMachines/jdk-22.jdk`)
- **MySQL 8+ or 9+** (`brew install mysql` — already installed and running locally)
- **Maven** (`brew install maven` or bundled `~/.m2/wrapper/dists` Maven)

## Step 1: Configure `.env`
Copy the template and replace placeholder values:
```bash
cp .env.example .env
```
Generate a strong JWT secret:
```bash
openssl rand -base64 48
```
Paste it as `JWT_SECRET=...` inside `.env`.

### Optional: Initial Admin Account
Never hardcode production admin passwords in source code. Choose either:
1. **Environment Bootstrap:** Set `SCAMSHIELD_BOOTSTRAP_ADMIN_NAME`, `SCAMSHIELD_BOOTSTRAP_ADMIN_EMAIL`, and `SCAMSHIELD_BOOTSTRAP_ADMIN_PASSWORD` (10+ chars) in `.env` before starting.
2. **One-Time Setup Endpoint:** Set `SCAMSHIELD_SETUP_TOKEN` in `.env` and call `POST /api/auth/setup-admin` once.

### Optional: External Threat Intelligence APIs
Set `VIRUSTOTAL_API_KEY` and/or `GOOGLE_SAFE_BROWSING_API_KEY` in `.env`. If blank, SCAMSHIELD transparently runs its local explainable detection engine and displays `UNAVAILABLE` for external intelligence.

## Step 2: Set Up MySQL Database
```bash
mysql -u root < db/setup-mysql.sql
```
*(Update the password in `db/setup-mysql.sql` to match `DB_PASSWORD` in `.env`.)*

Flyway automatically creates and migrates `roles`, `users`, `scans`, `threat_indicators`, `scan_reports`, and `audit_logs` on startup without ever deleting existing data.

## Step 3: Build & Start
```bash
./scripts/start.sh --rebuild
```
Open `http://localhost:8088`.

## Step 4: Enable Automatic Login Startup (macOS LaunchAgent)
```bash
./scripts/install-launchagent.sh
```
This installs `~/Library/LaunchAgents/com.scamshield.server.plist` (without storing any credentials inside the plist) and stages the runtime JAR, scripts, and `.env` (`0600`) inside `~/Library/Application Support/ScamShield/` so macOS TCC allows `launchd` to run it cleanly without Full Disk Access or `sudo`. SCAMSHIELD will start automatically at login, keep running independently of Antigravity/terminals, and auto-restart if it crashes.

To stop & remove auto-start:
```bash
./scripts/uninstall-launchagent.sh
```
