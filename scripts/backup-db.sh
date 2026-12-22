#!/usr/bin/env bash
# SCAMSHIELD MySQL Backup Script (reads credentials safely from .env)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/common.sh"

load_env
if [[ -z "${DB_USERNAME:-}" || -z "${DB_PASSWORD:-}" ]]; then
  echo "[ERROR] DB_USERNAME or DB_PASSWORD is missing in $ENV_FILE"
  exit 1
fi

TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"
OUT_FILE="${BACKUP_DIR}/${DB_NAME}_${TIMESTAMP}.sql"
MYSQLDUMP_BIN="$(command -v mysqldump || echo /opt/homebrew/bin/mysqldump)"

MYSQL_PWD="$DB_PASSWORD" "$MYSQLDUMP_BIN" \
  -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USERNAME" \
  --single-transaction --routines --triggers --no-tablespaces \
  "$DB_NAME" > "$OUT_FILE"

echo "[OK] Database backup created: $OUT_FILE ($(du -h "$OUT_FILE" | awk '{print $1}'))"
