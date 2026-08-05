"""
PhishGuard – Database Cleanup Script
=====================================
Removes zombie / incomplete analysis records while preserving history.

What it does:
  1. Identifies "zombie" url_analysis rows: status IN ('processing','failed').
  2. For zombies that are exact duplicates of a completed record (same UUID
     stored with a different string format — the SQLite hex-vs-dashed UUID
     issue that affected older dev databases), only the duplicate row is
     removed; children stay attached to the completed row.
  3. For true orphan zombies (no completed counterpart), the row AND all of
     its child records (features, predictions, risk score, SHAP, threat
     intelligence, trust tables) are removed.
  4. Remaining orphaned child rows (no parent analysis at all) are removed,
     plus SHAP feature-importance rows with no parent explanation and
     threat-intel child rows with no parent report.

UUID matching is DASH-NORMALISED everywhere (REPLACE('-','')) because older
SQLite dev databases store the same UUID as both hex (ORM-bound) and dashed
(server_default) strings; raw string comparison would wrongly flag valid
child records as orphans.

Safe by default:
    python scripts/cleanup_database.py            # dry-run, prints plan
    python scripts/cleanup_database.py --apply    # actually delete

Works against SQLite (dev) and PostgreSQL (production) via DATABASE_URL_SYNC.
"""

from __future__ import annotations

import re
import sys
import argparse
from pathlib import Path

# Allow running as a plain script from the backend/ directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import bindparam, create_engine, text  # noqa: E402


IDS_BIND = bindparam("ids", expanding=True)

# A dashed UUID is exactly 36 chars with dashes at positions 8/13/18/23.
_DASHED_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _columns(conn, table: str) -> list[str]:
    """Return column names for a table (SQLite + PG)."""
    if conn.dialect.name == "sqlite":
        rows = conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
        return [r[1] for r in rows]
    rows = conn.execute(
        text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = :t ORDER BY ordinal_position"
        ),
        {"t": table},
    ).fetchall()
    return [r[0] for r in rows]

# Dash-normalise a UUID column so hex and dashed forms compare equal.
UUID_NORM = "REPLACE(CAST({col} AS VARCHAR), '-', '')"


def _tables(conn) -> list[str]:
    """Return all table names in the database (SQLite + PG)."""
    if conn.dialect.name == "sqlite":
        rows = conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).fetchall()
        return [r[0] for r in rows]
    rows = conn.execute(
        text("SELECT table_name FROM information_schema.tables WHERE table_schema='public'")
    ).fetchall()
    return [r[0] for r in rows]


def _tables_with_column(conn, column: str) -> list[str]:
    """Return table names that contain the given column (SQLite + PG).

    Uses a simple per-table loop (portable across both drivers) rather than
    dialect-specific ARRAY binds.
    """
    tables = []
    if conn.dialect.name == "sqlite":
        names = [r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).fetchall()]
        for name in names:
            cols = conn.execute(text(f"PRAGMA table_info({name})")).fetchall()
            if any(row[1] == column for row in cols):
                tables.append(name)
    else:
        for (name,) in _tables(conn):
            row = conn.execute(
                text(
                    "SELECT 1 FROM information_schema.columns "
                    "WHERE table_name = :t AND column_name = :c LIMIT 1"
                ),
                {"t": name, "c": column},
            ).fetchone()
            if row:
                tables.append(name)
    return sorted(tables)


def collect_uuid_normalization(conn) -> dict:
    """Find columns containing dashed-UUID values.

    Legacy SQLite dev databases stored server-default UUIDs as dashed strings
    (str(uuid.uuid4())) while the ORM-bound FK columns were stored as 32-char
    hex — so every JOIN / relationship across those tables silently failed.
    Returns {table.column: dashed_row_count}.

    NOTE: This problem can only exist on SQLite. PostgreSQL stores native
    uuid values (dashes render identically for PKs and FKs), so the whole
    normalisation is skipped on non-SQLite dialects to avoid running
    LIKE/length on native uuid columns.
    """
    if conn.dialect.name != "sqlite":
        return {}
    targets: dict[str, int] = {}
    for table in _tables(conn):
        for col in _columns(conn, table):
            try:
                vals = conn.execute(
                    text(f"SELECT DISTINCT {col} FROM {table} WHERE {col} IS NOT NULL")
                ).fetchall()
            except Exception:
                continue
            if any(_DASHED_UUID_RE.match(str(v)) for (v,) in vals):
                n = conn.execute(
                    text(f"SELECT COUNT(*) FROM {table} WHERE {col} LIKE '%-%' AND length({col}) = 36")
                ).scalar()
                targets[f"{table}.{col}"] = int(n or 0)
    return targets


def apply_uuid_normalization(conn, targets: dict) -> dict:
    """Strip dashes from dashed-UUID values (idempotent, SQLite-only).

    Only rows whose value is exactly 36 chars (a dashed UUID) are touched,
    so ISO datetime strings and other text are never modified.
    """
    if conn.dialect.name != "sqlite" or not targets:
        return {}
    applied: dict[str, int] = {}
    for key in targets:
        table, col = key.split(".")
        result = conn.execute(
            text(
                f"UPDATE {table} SET {col} = REPLACE({col}, '-', '') "
                f"WHERE {col} LIKE '%-%' AND length({col}) = 36"
            )
        )
        applied[key] = result.rowcount or 0
    return applied


def collect_plan(conn) -> dict:
    """Analyse the database and return a cleanup plan (no writes)."""
    plan: dict = {
        "zombies": [],
        "orphan_analysis_ids": [],
        "shap_orphans": 0,
        "ti_sub_orphans": {},
    }

    rows = conn.execute(text("SELECT id, url, status FROM url_analysis")).fetchall()
    analysis_rows = [dict(r._mapping) for r in rows]

    # Normalised (dash-free) ids of analyses that survive the cleanup
    # (completed/cached). The same set serves two purposes:
    #   1. detect zombies that are exact duplicates of a completed record
    #      (same UUID, different string format) — only the duplicate is removed;
    #   2. identify orphaned child rows whose analysis_id matches NO parent.
    # Dash-normalisation means hex and dashed forms of the same UUID compare
    # equal (e.g. 90da6ee2-ded0-4d6c-9501-1594e2b011e5 == 90da6ee2ded04d6c95011594e2b011e5).
    surviving = {
        str(a["id"]).replace("-", "").lower()
        for a in analysis_rows if a["status"] not in ("processing", "failed")
    }

    zombies = [a for a in analysis_rows if a["status"] in ("processing", "failed")]
    for z in zombies:
        norm = str(z["id"]).replace("-", "").lower()
        plan["zombies"].append({
            "id": z["id"],
            "url": z["url"],
            "status": z["status"],
            "duplicate_of_completed": norm in surviving,
        })

    # ── Orphaned child rows ─────────────────────────────────────────────
    # Any child whose analysis_id matches NO surviving parent. Survivors
    # include the hex-form completed rows, so children of duplicate zombies
    # stay attached to their completed twin.
    orphan_analysis_ids: set[str] = set()
    for table in _tables_with_column(conn, "analysis_id"):
        if table == "url_analysis":
            continue
        child_rows = conn.execute(
            text(f"SELECT DISTINCT analysis_id FROM {table} WHERE analysis_id IS NOT NULL")
        ).fetchall()
        for (cid,) in child_rows:
            if str(cid).replace("-", "").lower() not in surviving:
                orphan_analysis_ids.add(cid)
    plan["orphan_analysis_ids"] = sorted(orphan_analysis_ids)

    # ── SHAP feature importance without a parent explanation ────────────
    all_tables = set(_tables(conn))
    if "shap_feature_importance" in all_tables and "shap_explanations" in all_tables:
        orphan_rows = conn.execute(
            text(
                "SELECT COUNT(*) FROM shap_feature_importance "
                "WHERE NOT EXISTS (SELECT 1 FROM shap_explanations "
                "WHERE " + UUID_NORM.format(col="shap_explanations.id") + " = "
                + UUID_NORM.format(col="shap_feature_importance.explanation_id") + ")"
            )
        ).scalar()
        plan["shap_orphans"] = int(orphan_rows or 0)

    # ── Threat-intel child rows without a parent report ─────────────────
    if "threat_intelligence_reports" in all_tables:
        for sub in ("virustotal_results", "safe_browsing_results", "abuseipdb_results", "whois_results", "ssl_results"):
            if sub not in all_tables:
                continue
            orphan_rows = conn.execute(
                text(
                    f"SELECT COUNT(*) FROM {sub} "
                    "WHERE NOT EXISTS (SELECT 1 FROM threat_intelligence_reports "
                    "WHERE " + UUID_NORM.format(col="threat_intelligence_reports.id") + " = "
                    + UUID_NORM.format(col=f"{sub}.report_id") + ")"
                )
            ).scalar()
            plan["ti_sub_orphans"][sub] = int(orphan_rows or 0)

    return plan


def apply_plan(conn, plan: dict) -> dict:
    """Execute the cleanup plan. Returns per-step deleted counts."""
    stats: dict = {"zombie_rows": 0, "child_rows": 0, "shap_orphans": 0, "ti_orphans": 0}

    zombie_ids = [z["id"] for z in plan["zombies"]]
    if zombie_ids:
        result = conn.execute(
            text("DELETE FROM url_analysis WHERE id IN :ids").bindparams(IDS_BIND),
            {"ids": list(zombie_ids)},
        )
        stats["zombie_rows"] = result.rowcount or 0

    # Delete orphaned children for true zombies (analysis_id in orphan set)
    orphan_ids = plan.get("orphan_analysis_ids") or []
    if orphan_ids:
        for table in _tables_with_column(conn, "analysis_id"):
            if table == "url_analysis":
                continue
            result = conn.execute(
                text(f"DELETE FROM {table} WHERE analysis_id IN :ids").bindparams(IDS_BIND),
                {"ids": list(orphan_ids)},
            )
            stats["child_rows"] += result.rowcount or 0

    # SHAP feature-importance orphans
    if plan.get("shap_orphans"):
        result = conn.execute(
            text(
                "DELETE FROM shap_feature_importance "
                "WHERE NOT EXISTS (SELECT 1 FROM shap_explanations "
                "WHERE " + UUID_NORM.format(col="shap_explanations.id") + " = "
                + UUID_NORM.format(col="shap_feature_importance.explanation_id") + ")"
            )
        )
        stats["shap_orphans"] = result.rowcount or 0

    # Threat-intel sub-table orphans
    for sub, count in (plan.get("ti_sub_orphans") or {}).items():
        if count:
            result = conn.execute(
                text(
                    f"DELETE FROM {sub} "
                    "WHERE NOT EXISTS (SELECT 1 FROM threat_intelligence_reports "
                    "WHERE " + UUID_NORM.format(col="threat_intelligence_reports.id") + " = "
                    + UUID_NORM.format(col=f"{sub}.report_id") + ")"
                )
            )
            stats["ti_orphans"] += result.rowcount or 0

    conn.commit()
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Clean zombie analysis records.")
    parser.add_argument("--apply", action="store_true", help="Actually delete rows (default: dry-run)")
    args = parser.parse_args()

    from app.core.config import get_settings

    settings = get_settings()
    engine = create_engine(settings.DATABASE_URL_SYNC)
    print(f"Target database: {engine.dialect.name} ({engine.url.render_as_string(hide_password=True)})")

    with engine.connect() as conn:
        uuid_targets = collect_uuid_normalization(conn)

    if uuid_targets:
        print("\nDashed-UUID columns (will be normalised to hex):")
        for key, n in sorted(uuid_targets.items()):
            print(f"  {key}: {n} row(s)")
    else:
        print("\nNo dashed-UUID columns found — formats already consistent.")

    with engine.begin() as conn:
        plan = collect_plan(conn)

    print(f"\nZombie url_analysis rows (processing/failed): {len(plan['zombies'])}")
    for z in plan["zombies"]:
        tag = "DUPLICATE of completed (children kept)" if z["duplicate_of_completed"] else "true orphan (children removed)"
        print(f"  - {z['id']}  status={z['status']}  {z['url'][:60]!r}  [{tag}]")
    print(f"Orphaned child rows to remove: {len(plan.get('orphan_analysis_ids', []))}")
    print(f"SHAP feature-importance orphans: {plan.get('shap_orphans', 0)}")
    for sub, count in (plan.get("ti_sub_orphans") or {}).items():
        print(f"  threat-intel orphans ({sub}): {count}")

    if not args.apply:
        print("\nDry-run complete. Re-run with --apply to apply normalisation and deletes.")
        return

    with engine.begin() as conn:
        norm_stats = apply_uuid_normalization(conn, uuid_targets)
        stats = apply_plan(conn, plan)

    if norm_stats:
        print("\nUUID normalisation applied (dashed -> hex):")
        for key, n in sorted(norm_stats.items()):
            print(f"  {key}: {n}")

    print("\nCleanup applied:")
    for k, v in stats.items():
        print(f"  {k}: {v}")

    # Final state
    with engine.connect() as conn:
        total = conn.execute(text("SELECT COUNT(*) FROM url_analysis")).scalar()
        statuses = conn.execute(
            text("SELECT status, COUNT(*) FROM url_analysis GROUP BY status")
        ).fetchall()
        print(f"\nFinal url_analysis count: {total} ({dict(statuses)})")


if __name__ == "__main__":
    main()
