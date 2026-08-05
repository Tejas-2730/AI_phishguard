# PhishGuard — Database Production Guide

**Version:** 1.0
**Applies to:** PostgreSQL 16 (production). SQLite remains the local-dev engine.

---

## 1. Production Topology

```
                ┌────────────────────────────┐
   API (N) ────►│   PgBouncer (connection   │
   Workers ────►│   pooler, transactional)  │
                └──────────────┬─────────────┘
                               ▼
                ┌────────────────────────────┐
                │   PostgreSQL 16 (primary)  │ ──► streaming replica (read scaling,
                └──────────────┬─────────────┘      failover target, DR)
                               │
                    automated backups (daily) + WAL archiving (PITR)
```

- **Primary + one read replica** for a SOC platform at analyst scale.
- **PgBouncer** (transaction pooling) in front so 100s of API connections collapse into a few dozen real connections.

---

## 2. Connection Pooling

The app already uses SQLAlchemy async pooling (`app/db/session.py`):

| Setting | Value | Rationale |
|---|---|---|
| `pool_size` | 10 | Connections held per API worker |
| `max_overflow` | 20 | Burst headroom |
| `pool_pre_ping` | true | Detect dead connections (RDS 30-min idle close) |
| `pool_recycle` | 3600 s | Recycle before provider idle timeouts |

Rules for production:
- Keep `pool_size × workers` well under the DB `max_connections`.
  `4 workers × (10+20) = 120` → set PgBouncer `default_pool_size=60`, DB `max_connections=200+`.
- Configure via env: `PHISHGUARD_DATABASE_POOL_SIZE`, `PHISHGUARD_DATABASE_MAX_OVERFLOW`.
- Run **Alembic migrations against the primary** with a low pool (env.py already uses `NullPool`).

---

## 3. Migration Management (Alembic)

### Baseline
`backend/alembic/versions/001_full_baseline.py` — creates the **entire current schema** (59 tables) and seeds default roles + ML model registry rows. Targets PostgreSQL; guards `pgcrypto` and `ON CONFLICT` seeds to the Postgres dialect.

### Workflow
```bash
cd backend
export PHISHGUARD_DATABASE_URL_SYNC=postgresql+psycopg2://user:pass@db:5432/phishguard

# 1. Apply all migrations
alembic upgrade head

# 2. Create a new migration after a model change
alembic revision --autogenerate -m "add_x_table"

# 3. Review the generated file, then apply
alembic upgrade head

# 4. Roll back one step (rare in prod — prefer forward fixes)
alembic downgrade -1
```

### Zero-downtime deploy pattern
1. Deploy the migration as a **separate job** (not inside app startup).
2. Run `alembic upgrade head` before the new API version starts serving.
3. For large tables use `op.execute("CREATE INDEX CONCURRENTLY …")` (env.py supports it) and avoid long-locking DDL.

### CI
The CI pipeline validates that migrations are consistent:
```bash
alembic upgrade head --sql   # offline render; any SQL error fails the build
```

---

## 4. Indexing Strategy

Most models already declare indexes via `__table_args__` (verified in the baseline migration). Hot paths and their indexes:

| Query pattern | Table | Index |
|---|---|---|
| URL dedup cache | `url_analysis` | `ix_url_analysis_url_hash`, `ix_url_analysis_submitted_at` |
| Dashboard aggregation | `url_analysis` | `ix_url_analysis_status`, `ix_url_analysis_final_verdict` |
| Alerts queue | `soc_alerts` | `ix_soc_alerts_status`, `ix_soc_alerts_severity`, `ix_soc_alerts_created_at` |
| Risk register | `risk_scores` | `ix_risk_scores_score`, `ix_risk_scores_band` |
| SOC audit | `soc_audit_entries` | `ix_soc_audit_action`, `ix_soc_audit_timestamp` |
| Refresh-token rotation | `refresh_tokens` | `ix_refresh_tokens_user_id`, `ix_refresh_tokens_family_id` |
| JWT jti blacklist | `revoked_tokens` | `ix_revoked_tokens_jti` |
| IOC lookup | `soc_iocs` | `ix_soc_iocs_value`, `ix_soc_iocs_type` |
| Timelines | `soc_timeline_events` | `ix_soc_timeline_timestamp` |

### Query optimization checklist
- `EXPLAIN (ANALYZE, BUFFERS)` before/after schema changes.
- Use `selectinload` (already used) — never N+1 in async ORM.
- Partial indexes where most rows share a value (e.g. `WHERE status = 'new'` for the alert queue).
- Periodic `VACUUM (ANALYZE)`; autovacuum on by default — monitor `dead_tuples`.

---

## 5. Backup Strategy

| Tier | Cadence | Mechanism | Retention |
|---|---|---|---|
| Full logical backup | Daily 01:30 UTC | `pg_dump -Fc` (custom) | 14 days local + object storage |
| Point-in-time recovery | Continuous | WAL archiving (managed provider) | 7–30 days |
| Replica | Streaming | Provider-managed | n/a |

### Automated daily backup
Cron: `30 1 * * * bash /opt/phishguard/scripts/db_backup.sh`

Environment for the script:
```
PGHOST=…  PGPORT=5432  PGUSER=phishguard_backup  PGDATABASE=phishguard
BACKUP_DIR=/var/backups/phishguard  KEEP_DAYS=14
S3_BUCKET=s3://phishguard-backups    # optional
```

Managed-provider alternatives (recommended): RDS automated backups + manual snapshots, Cloud SQL backups, Neon PITR — plus the logical dump as an independent copy.

---

## 6. Restore Testing (mandatory)

Restore testing proves the backups actually work **before** you need them.

Weekly procedure (automate with the same script):
```bash
# 1. Create a scratch database
createuser -s phishguard_restore_test
createdb -O phishguard_restore_test phishguard_restore

# 2. Restore the most recent dump
bash scripts/db_restore.sh \
    "$(ls -t /var/backups/phishguard/phishguard_*.dump | head -1)" \
    phishguard_restore \
    PGHOST=… PGUSER=phishguard_restore_test

# 3. Verify data integrity + app boot against the restored DB
psql -d phishguard_restore -c "SELECT count(*) FROM url_analysis;"
PHISHGUARD_DATABASE_URL=postgresql+asyncpg://…/phishguard_restore \
    python -c "from main import create_app; create_app()"

# 4. Drop the scratch DB
dropdb phishguard_restore
```

**RPO/RTO targets:** RPO ≤ 24 h (daily dump) or ≤ 5 min with WAL; RTO ≤ 30 min from warm standby / replica promotion.

---

## 7. Operational Runbook Snippets

```bash
# Connection count
psql -c "SELECT count(*) FROM pg_stat_activity;"

# Long queries
psql -c "SELECT pid, now()-query_start AS dur, state, left(query,80) FROM pg_stat_activity WHERE state='active' ORDER BY dur DESC LIMIT 10;"

# Bloat check
psql -c "SELECT relname, n_dead_tup FROM pg_stat_user_tables ORDER BY n_dead_tup DESC LIMIT 10;"

# Unused indexes (after a week of traffic)
psql -c "SELECT schemaname, relname, indexrelname, idx_scan FROM pg_stat_user_indexes WHERE idx_scan = 0 ORDER BY relname;"

# Manual VACUUM ANALYZE after bulk imports
psql -c "VACUUM (ANALYZE);"
```

---

## 8. Failover & DR

- **Replica promotion**: promote the streaming replica, repoint the app DNS/connection string, verify `alembic current`.
- **App resilience**: `pool_pre_ping` + `pool_recycle` make the app tolerate brief DB restarts without worker restarts.
- **DR region (optional)**: nightly dump shipped to object storage in a second region = always-restorable floor.

---

*End of database production guide.*
