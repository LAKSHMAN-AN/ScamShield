#!/usr/bin/env bash
# Cleanly unloads and removes the SCAMSHIELD macOS LaunchAgent.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/common.sh"

UID_NUM="$(id -u)"
if [[ -f "$LAUNCHD_PLIST" ]]; then
  launchctl bootout "gui/${UID_NUM}" "$LAUNCHD_PLIST" >/dev/null 2>&1 || true
  launchctl unload "$LAUNCHD_PLIST" >/dev/null 2>&1 || true
  rm -f "$LAUNCHD_PLIST"
  echo "[OK] LaunchAgent removed: $LAUNCHD_PLIST"
else
  echo "[INFO] LaunchAgent was not installed."
fi

"$SCRIPT_DIR/stop.sh" || true
