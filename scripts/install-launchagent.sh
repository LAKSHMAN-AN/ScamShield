#!/usr/bin/env bash
# Installs macOS LaunchAgent so SCAMSHIELD starts automatically at login
# and restarts automatically after unexpected crashes.
#
# NOTE (macOS TCC): launchd blocks background /bin/bash processes from reading ~/Downloads.
# To work reliably without Full Disk Access or sudo, this installer stages the compiled JAR,
# runtime scripts, and .env (chmod 0600) into ~/Library/Application Support/ScamShield/.
# NO credentials are ever placed inside the LaunchAgent plist itself.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/common.sh"

load_env
RUNTIME_DIR="$HOME/Library/Application Support/ScamShield"
RUNTIME_LOG_DIR="$RUNTIME_DIR/logs"
mkdir -p "$HOME/Library/LaunchAgents" "$RUNTIME_DIR/scripts" "$RUNTIME_DIR/target" "$RUNTIME_DIR/backups" "$RUNTIME_LOG_DIR"

if [[ ! -f "$JAR_FILE" ]]; then
  echo "[INFO] JAR not found yet; running initial build..."
  MVN_BIN="$(find_mvn || true)"
  if [[ -z "$MVN_BIN" ]]; then
    echo "[ERROR] Maven not found. Build target/scamshield.jar first."
    exit 1
  fi
  JAVA_BIN="$(find_java || true)"
  export JAVA_HOME="$(cd "$(dirname "$JAVA_BIN")/.." && pwd)"
  (cd "$PROJECT_DIR" && "$MVN_BIN" -q package -DskipTests)
fi

if [[ ! -f "$ENV_FILE" ]]; then
  echo "[ERROR] Missing .env file at $ENV_FILE"
  exit 1
fi

# Stop any manually started or previously installed instance first
UID_NUM="$(id -u)"
if [[ -f "$LAUNCHD_PLIST" ]]; then
  launchctl bootout "gui/${UID_NUM}" "$LAUNCHD_PLIST" >/dev/null 2>&1 || true
  launchctl unload "$LAUNCHD_PLIST" >/dev/null 2>&1 || true
fi
"$SCRIPT_DIR/stop.sh" || true

# Stage runtime artifacts into TCC-safe Application Support directory
cp -f "$JAR_FILE" "$RUNTIME_DIR/target/scamshield.jar"
cp -f "$SCRIPT_DIR"/*.sh "$RUNTIME_DIR/scripts/"
chmod +x "$RUNTIME_DIR/scripts/"*.sh
cp -f "$ENV_FILE" "$RUNTIME_DIR/.env"
chmod 600 "$RUNTIME_DIR/.env"

cat > "$LAUNCHD_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LAUNCHD_LABEL}</string>

    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>${RUNTIME_DIR}/scripts/start.sh</string>
        <string>--foreground</string>
    </array>

    <key>WorkingDirectory</key>
    <string>${RUNTIME_DIR}</string>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
        <key>Crashed</key>
        <true/>
    </dict>

    <key>ThrottleInterval</key>
    <integer>10</integer>

    <key>StandardOutPath</key>
    <string>${RUNTIME_LOG_DIR}/launchd-stdout.log</string>

    <key>StandardErrorPath</key>
    <string>${RUNTIME_LOG_DIR}/launchd-stderr.log</string>

    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>
PLIST

# Validate plist syntax before loading
plutil -lint "$LAUNCHD_PLIST"

if launchctl bootstrap "gui/${UID_NUM}" "$LAUNCHD_PLIST" 2>/dev/null; then
  echo "[OK] Installed & loaded LaunchAgent via launchctl bootstrap."
else
  launchctl load -w "$LAUNCHD_PLIST"
  echo "[OK] Installed & loaded LaunchAgent via launchctl load."
fi

echo "     Runtime: $RUNTIME_DIR"
echo "     Plist:   $LAUNCHD_PLIST"
echo "     Logs:    $RUNTIME_LOG_DIR/scamshield.log"
echo "[INFO] Waiting for health check at ${HEALTH_URL}..."
if wait_for_health 45; then
  echo "[OK] SCAMSHIELD LaunchAgent is UP and healthy at http://localhost:${SERVER_PORT}"
else
  echo "[WARN] Health check still starting. Check: tail -n 30 \"$RUNTIME_LOG_DIR/launchd-stderr.log\""
  exit 1
fi
