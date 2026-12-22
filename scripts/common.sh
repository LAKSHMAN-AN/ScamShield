#!/usr/bin/env bash
# SCAMSHIELD Shared macOS Runtime Helpers
# Safely resolves project paths (including spaces/unicode), loads .env, detects Java & MySQL.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LOG_DIR="$PROJECT_DIR/logs"
BACKUP_DIR="$PROJECT_DIR/backups"
PID_FILE="$PROJECT_DIR/.scamshield.pid"
JAR_FILE="$PROJECT_DIR/target/scamshield.jar"
ENV_FILE="$PROJECT_DIR/.env"
APP_LOG="$LOG_DIR/scamshield.log"
LAUNCHD_LABEL="com.scamshield.server"
LAUNCHD_PLIST="$HOME/Library/LaunchAgents/${LAUNCHD_LABEL}.plist"

mkdir -p "$LOG_DIR" "$BACKUP_DIR"

load_env() {
  if [[ -f "$ENV_FILE" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set +a
  fi
  SERVER_PORT="${SERVER_PORT:-8088}"
  DB_HOST="${DB_HOST:-127.0.0.1}"
  DB_PORT="${DB_PORT:-3306}"
  DB_NAME="${DB_NAME:-scamshield_db}"
  HEALTH_URL="http://127.0.0.1:${SERVER_PORT}/api/health"
}

find_java() {
  if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
    echo "$JAVA_HOME/bin/java"
    return 0
  fi
  if [[ -x "/Library/Java/JavaVirtualMachines/jdk-22.jdk/Contents/Home/bin/java" ]]; then
    echo "/Library/Java/JavaVirtualMachines/jdk-22.jdk/Contents/Home/bin/java"
    return 0
  fi
  if command -v /usr/libexec/java_home >/dev/null 2>&1; then
    local jh
    jh="$(/usr/libexec/java_home -v 21+ 2>/dev/null || true)"
    if [[ -n "$jh" && -x "$jh/bin/java" ]]; then
      echo "$jh/bin/java"
      return 0
    fi
  fi
  if command -v java >/dev/null 2>&1; then
    command -v java
    return 0
  fi
  echo ""
  return 1
}

find_mvn() {
  if command -v mvn >/dev/null 2>&1; then
    command -v mvn
    return 0
  fi
  local wrapper_mvn
  wrapper_mvn="$(find "$HOME/.m2/wrapper/dists" -maxdepth 4 -name mvn -type f 2>/dev/null | head -n 1 || true)"
  if [[ -n "$wrapper_mvn" && -x "$wrapper_mvn" ]]; then
    echo "$wrapper_mvn"
    return 0
  fi
  echo ""
  return 1
}

is_pid_running() {
  local pid="$1"
  [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}

is_scamshield_pid() {
  local pid="$1"
  if ! is_pid_running "$pid"; then
    return 1
  fi
  local cmd
  cmd="$(ps -p "$pid" -o command= 2>/dev/null || true)"
  [[ "$cmd" == *"scamshield.jar"* ]]
}

get_running_pid() {
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid="$(tr -d '[:space:]' < "$PID_FILE")"
    if is_scamshield_pid "$pid"; then
      echo "$pid"
      return 0
    fi
    rm -f "$PID_FILE"
  fi
  local pg
  pg="$(pgrep -f "scamshield\\.jar" | head -n 1 || true)"
  if [[ -n "$pg" ]] && is_scamshield_pid "$pg"; then
    echo "$pg"
    return 0
  fi
  echo ""
  return 1
}

wait_for_mysql() {
  local retries="${1:-15}"
  local i=1
  while (( i <= retries )); do
    if nc -z "$DB_HOST" "$DB_PORT" >/dev/null 2>&1; then
      return 0
    fi
    if command -v /opt/homebrew/bin/mysqladmin >/dev/null 2>&1; then
      if /opt/homebrew/bin/mysqladmin ping -h "$DB_HOST" -P "$DB_PORT" --silent >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 1
    ((i++))
  done
  return 1
}

wait_for_health() {
  local retries="${1:-45}"
  local i=1
  while (( i <= retries )); do
    if curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
    ((i++))
  done
  return 1
}
