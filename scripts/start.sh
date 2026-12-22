#!/usr/bin/env bash
# SCAMSHIELD Start Script (macOS persistent detached runner)
# Usage:
#   ./scripts/start.sh              # normal detached background start
#   ./scripts/start.sh --rebuild    # rebuild JAR first, then start
#   ./scripts/start.sh --foreground # used internally by macOS launchd

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/common.sh"

REBUILD=false
FOREGROUND=false
for arg in "$@"; do
  case "$arg" in
    --rebuild) REBUILD=true ;;
    --foreground) FOREGROUND=true ;;
  esac
done

load_env

JAVA_BIN="$(find_java || true)"
if [[ -z "$JAVA_BIN" ]]; then
  echo "[ERROR] Java 21+ runtime not found. Install Temurin JDK 21 or set JAVA_HOME."
  exit 1
fi
export JAVA_HOME="$(cd "$(dirname "$JAVA_BIN")/.." && pwd)"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "[ERROR] Missing .env file at $ENV_FILE"
  echo "        Copy .env.example to .env and configure DB_PASSWORD and JWT_SECRET first."
  exit 1
fi

# Prevent duplicate instances
EXISTING_PID="$(get_running_pid || true)"
if [[ -n "$EXISTING_PID" && "$FOREGROUND" == "false" ]]; then
  echo "[INFO] SCAMSHIELD is already running (PID $EXISTING_PID) on http://localhost:${SERVER_PORT}"
  exit 0
fi

# Check port conflict if another process occupies SERVER_PORT
if lsof -nP -iTCP:"$SERVER_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  PORT_OWNER="$(lsof -nP -iTCP:"$SERVER_PORT" -sTCP:LISTEN -t | head -n 1 || true)"
  if [[ -n "$PORT_OWNER" ]] && ! is_scamshield_pid "$PORT_OWNER"; then
    echo "[ERROR] Port ${SERVER_PORT} is already in use by PID ${PORT_OWNER}."
    lsof -nP -iTCP:"$SERVER_PORT" -sTCP:LISTEN
    exit 1
  fi
fi

# Build JAR if missing or --rebuild requested
if [[ "$REBUILD" == "true" || ! -f "$JAR_FILE" ]]; then
  MVN_BIN="$(find_mvn || true)"
  if [[ -z "$MVN_BIN" ]]; then
    echo "[ERROR] Maven not found and $JAR_FILE does not exist. Install Maven (brew install maven)."
    exit 1
  fi
  echo "[INFO] Building SCAMSHIELD JAR..."
  (cd "$PROJECT_DIR" && "$MVN_BIN" -q package -DskipTests)
fi

# Wait for MySQL readiness before launching Spring Boot
echo "[INFO] Checking MySQL readiness at ${DB_HOST}:${DB_PORT}..."
if ! wait_for_mysql 20; then
  echo "[ERROR] MySQL is not reachable at ${DB_HOST}:${DB_PORT}."
  echo "        Start MySQL on macOS first (e.g., brew services start mysql)."
  exit 1
fi
echo "[OK] MySQL is reachable."

if [[ "$FOREGROUND" == "true" ]]; then
  # launchd supervises this process directly and handles automatic crash restart
  echo $$ > "$PID_FILE"
  echo "[$(date -u +"%Y-%m-%dT%H:%M:%SZ")] Starting SCAMSHIELD (launchd foreground) on port ${SERVER_PORT}..." >> "$APP_LOG"
  exec "$JAVA_BIN" \
    -Xms128m -Xmx512m \
    -Djava.awt.headless=true \
    -jar "$JAR_FILE" \
    --server.port="$SERVER_PORT"
fi

# Detached persistent background launch independent of terminal / Antigravity session
echo "[INFO] Starting SCAMSHIELD in background on http://localhost:${SERVER_PORT} ..."
nohup "$JAVA_BIN" \
  -Xms128m -Xmx512m \
  -Djava.awt.headless=true \
  -jar "$JAR_FILE" \
  --server.port="$SERVER_PORT" \
  >> "$APP_LOG" 2>&1 < /dev/null &
NEW_PID=$!
echo "$NEW_PID" > "$PID_FILE"
disown "$NEW_PID" 2>/dev/null || true

echo "[INFO] Waiting for health endpoint ${HEALTH_URL} (PID ${NEW_PID})..."
if wait_for_health 45; then
  echo "[OK] SCAMSHIELD is UP and healthy!"
  echo "     URL:  http://localhost:${SERVER_PORT}"
  echo "     PID:  ${NEW_PID}"
  echo "     Logs: ${APP_LOG}"
  exit 0
else
  echo "[ERROR] SCAMSHIELD did not become healthy within 45 seconds. Recent logs:"
  tail -n 40 "$APP_LOG" || true
  exit 1
fi
