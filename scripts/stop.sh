#!/usr/bin/env bash
# SCAMSHIELD Safe Graceful Shutdown Script

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/common.sh"

load_env

PID="$(get_running_pid || true)"
if [[ -z "$PID" ]]; then
  echo "[INFO] SCAMSHIELD is not currently running."
  rm -f "$PID_FILE"
  exit 0
fi

echo "[INFO] Sending graceful SIGTERM to SCAMSHIELD (PID ${PID})..."
kill -TERM "$PID" 2>/dev/null || true

for _ in $(seq 1 20); do
  if ! is_pid_running "$PID"; then
    rm -f "$PID_FILE"
    echo "[OK] SCAMSHIELD stopped gracefully."
    exit 0
  fi
  sleep 1
done

echo "[WARN] Process still alive after 20s; sending SIGKILL..."
kill -KILL "$PID" 2>/dev/null || true
rm -f "$PID_FILE"
echo "[OK] SCAMSHIELD terminated."
