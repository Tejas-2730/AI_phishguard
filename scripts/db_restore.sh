#!/usr/bin/env bash
# ===================================================================
# PhishGuard – PostgreSQL restore
#   Restores a pg_dump custom-format backup into a target database.
#
# RESTORE TESTING (do this weekly, never against production):
#   createuser -s phishguard_restore_test
#   createdb -O phishguard_restore_test phishguard_restore
#   bash scripts/db_restore.sh /path/to/backup.dump phishguard_restore \
#        PGHOST=localhost PGUSER=phishguard_restore_test
#   psql -d phishguard_restore -c "SELECT count(*) FROM url_analysis;"
#
# Usage:
#   bash scripts/db_restore.sh <backup.dump> [target_db] [VAR=value ...]
# ===================================================================
set -euo pipefail

DUMP="${1:?Usage: $0 <backup.dump> [target_db]}"
TARGET_DB="${2:-phishguard}"
shift 2 || true

# Allow inline overrides: PGHOST=... PGUSER=...
for arg in "$@"; do export "$arg"; done

: "${PGHOST:=localhost}"
: "${PGPORT:=5432}"
: "${PGUSER:=phishguard}"
: "${PGRESTORE_JOBS:=4}"       # parallel restore (custom format)

[[ -f "$DUMP" ]] || { echo "✗ Backup file not found: $DUMP"; exit 1; }

echo "[$(date -Is)] Restoring $DUMP → database '$TARGET_DB'"
echo "  Target: ${PGHOST}:${PGPORT} user=${PGUSER}"

# Sanity: refuse to restore into a live-looking production DB by accident.
if [[ "${ALLOW_PROD_RESTORE:-false}" != "true" ]]; then
    case "$TARGET_DB" in
        phishguard|prod|production) echo "✗ Refusing to restore into '$TARGET_DB'. Set ALLOW_PROD_RESTORE=true to override."; exit 1 ;;
    esac
fi

PGPASSWORD="${PGPASSWORD:-}" pg_restore \
    --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
    --dbname "$TARGET_DB" \
    --jobs "$PGRESTORE_JOBS" --no-owner --verbose \
    "$DUMP"

echo "[$(date -Is)] Restore complete"
echo "  Verify: psql -d $TARGET_DB -c \"SELECT count(*) FROM url_analysis;\""
