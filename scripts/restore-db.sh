#!/usr/bin/env bash
# SCAMSHIELD MySQL Restore Script
# Usage: ./scripts/restore-db.sh backups/scamshield_db_YYYYMMDD_HHMMSS.sql

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/common.sh"

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <path-to-backup.sql>"
  exit 1
fi

BACKUP_FILE="$1"
if [[ ! -f "$BACKUP_FILE" ]]; then
  echo "[ERROR] Backup file not found: $BACKUP_FILE"
  exit 1
fi

load_env
MYSQL_BIN="$(command -v mysql || echo /opt/homebrew/bin/mysql)"

echo "[INFO] Restoring ${BACKUP_FILE} into ${DB_NAME} at ${DB_HOST}:${DB_PORT}..."
MYSQL_PWD="$DB_PASSWORD" "$MYSQL_BIN" \
  -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USERNAME" \
  "$DB_NAME" < "$BACKUP_FILE"

echo "[OK] Database restore completed successfully."
