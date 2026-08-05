#!/usr/bin/env bash
# ===================================================================
# PhishGuard – PostgreSQL backup
#   Dumps the production database to a timestamped file, keeps N local
#   copies, and optionally uploads to object storage (S3-compatible).
#
# Usage (cron daily):
#   30 1 * * *  bash /opt/phishguard/scripts/db_backup.sh >> /var/log/phishguard-backup.log 2>&1
# ===================================================================
set -euo pipefail

: "${PGHOST:=localhost}"
: "${PGPORT:=5432}"
: "${PGUSER:=phishguard}"
: "${PGDATABASE:=phishguard}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/phishguard}"
KEEP_DAYS="${KEEP_DAYS:-14}"
S3_BUCKET="${S3_BUCKET:-}"          # optional, e.g. s3://phishguard-backups
S3_PREFIX="${S3_PREFIX:-phishguard}"

mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d_%H%M%S)"
FILE="${BACKUP_DIR}/phishguard_${STAMP}.dump"

echo "[$(date -Is)] Starting backup → $FILE"

# Plain custom-format dump (pg_restore compatible, compressed, supports PITR for
# consistent restores; add --no-owner for cross-environment restores).
PGPASSWORD="${PGPASSWORD:-}" pg_dump \
    --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
    --dbname "$PGDATABASE" \
    --format=custom --compress=9 --no-owner \
    > "$FILE"

echo "[$(date -Is)] Dump size: $(du -h "$FILE" | cut -f1)"

# Upload to object storage if configured (AWS CLI / MinIO / S3-compatible).
if [[ -n "$S3_BUCKET" ]]; then
    echo "[$(date -Is)] Uploading to ${S3_BUCKET}/${S3_PREFIX}/${STAMP}.dump"
    aws s3 cp "$FILE" "${S3_BUCKET}/${S3_PREFIX}/${STAMP}.dump" --only-show-errors
fi

# Local retention
find "$BACKUP_DIR" -name 'phishguard_*.dump' -mtime "+${KEEP_DAYS}" -delete

echo "[$(date -Is)] Backup complete"
