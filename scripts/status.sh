#!/usr/bin/env bash
# SCAMSHIELD Status & Health Check Script

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/common.sh"

load_env

echo "=== SCAMSHIELD Service Status ==="
echo "Project Dir:  $PROJECT_DIR"
echo "URL:          http://localhost:${SERVER_PORT}"
echo "Log File:     $APP_LOG"

PID="$(get_running_pid || true)"
if [[ -n "$PID" ]]; then
  echo "Process:      RUNNING (PID $PID)"
else
  echo "Process:      STOPPED"
fi

if [[ -f "$LAUNCHD_PLIST" ]]; then
  echo "LaunchAgent:  INSTALLED ($LAUNCHD_PLIST)"
  if launchctl list 2>/dev/null | grep -q "$LAUNCHD_LABEL"; then
    echo "launchd State: LOADED"
  else
    echo "launchd State: NOT LOADED"
  fi
else
  echo "LaunchAgent:  NOT INSTALLED"
fi

if nc -z "$DB_HOST" "$DB_PORT" >/dev/null 2>&1; then
  echo "MySQL:        REACHABLE (${DB_HOST}:${DB_PORT})"
else
  echo "MySQL:        UNREACHABLE (${DB_HOST}:${DB_PORT})"
fi

if lsof -nP -iTCP:"$SERVER_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port ${SERVER_PORT}:    LISTENING"
else
  echo "Port ${SERVER_PORT}:    CLOSED"
fi

echo "--- Live Health Response (${HEALTH_URL}) ---"
if ! curl -fsS --max-time 3 "$HEALTH_URL"; then
  echo "Health endpoint unreachable."
fi
echo ""
