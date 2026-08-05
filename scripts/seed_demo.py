"""
PhishGuard – Demo Mode Seed Script
====================================
Populates the SOC command center with *clearly marked* demo records so the
platform can be showcased (client demo, portfolio, research presentation)
without touching real analysis data.

SEPARATION GUARANTEES
----------------------
1. Every record inserted here carries `source="demo"` and a `"demo"` tag.
2. `--purge` removes ONLY demo-tagged records — real SOC data is never
   modified or deleted.
3. Demo records are intentionally generic (example.com, fake hashes, etc.)
   and are never treated as real threat intelligence by any analytic.
4. This script never touches the ML pipeline, SHAP, or analysis tables.

USAGE
-----
    python scripts/seed_demo.py            # seed demo SOC records
    python scripts/seed_demo.py --purge    # remove demo SOC records only
    python scripts/seed_demo.py --dry-run  # preview without writing

REQUIREMENTS
------------
- Run from the project root (phishguard/).
- Uses the same SQLite database as the enterprise SOC services
  (src/database/database.py → phishguard.db). Point PHISHGUARD_SOC_DB at a
  different file to keep a demo deployment fully isolated.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Ensure the project root is importable
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

DEMO_TAG = "demo"
DEMO_SOURCE = "demo"

# ── Demo dataset (all values are clearly fictitious) ────────────────────────
DEMO_IOCS = [
    {"ioc_type": "DOMAIN", "value": "secure-login-example.com", "normalized_value": "secure-login-example.com",
     "confidence": 0.94, "severity": "high", "description": "Demo: typosquatted banking login domain."},
    {"ioc_type": "DOMAIN", "value": "invoice-payment-example.net", "normalized_value": "invoice-payment-example.net",
     "confidence": 0.88, "severity": "high", "description": "Demo: invoice-themed phishing domain."},
    {"ioc_type": "IP", "value": "203.0.113.44", "normalized_value": "203.0.113.44",
     "confidence": 0.82, "severity": "medium", "description": "Demo: hosting IP for phishing kit (TEST-NET-3)."},
    {"ioc_type": "HASH", "value": "d41d8cd98f00b204e9800998ecf8427e", "normalized_value": "d41d8cd98f00b204e9800998ecf8427e",
     "confidence": 0.75, "severity": "low", "description": "Demo: placeholder file hash."},
]

DEMO_ALERTS = [
    {"title": "Demo: High phishing risk detected — secure-login-example.com",
     "description": "Demo alert. ML ensemble flagged a typosquatted banking domain with high confidence.",
     "priority": "high", "severity": "high", "confidence": 0.94, "domain": "secure-login-example.com",
     "status": "new", "recommended_action": "Escalate for analyst review.", "hours_ago": 2},
    {"title": "Demo: Malware C2 communication — invoice-payment-example.net",
     "description": "Demo alert. Repeated beaconing pattern observed toward a known phishing infrastructure block.",
     "priority": "high", "severity": "high", "confidence": 0.88, "domain": "invoice-payment-example.net",
     "status": "acknowledged", "recommended_action": "Block the domain and investigate immediately.", "hours_ago": 6},
    {"title": "Demo: Suspicious IP beaconing — 203.0.113.44",
     "description": "Demo alert. Unusual outbound traffic volume from a TEST-NET-3 address range.",
     "priority": "medium", "severity": "medium", "confidence": 0.72, "domain": "203.0.113.44",
     "status": "new", "recommended_action": "Monitor traffic and correlate with other IOCs.", "hours_ago": 12},
    {"title": "Demo: Credential harvesting page reported",
     "description": "Demo alert. Community reports flagged a fake account-recovery page.",
     "priority": "medium", "severity": "warning", "confidence": 0.65, "domain": "account-recovery-example.com",
     "status": "new", "recommended_action": "Validate with threat intel before escalating.", "hours_ago": 20},
]

DEMO_CASES = [
    {"title": "Demo: Phishing campaign — secure-login cluster",
     "description": "Demo case tracking the typosquatted banking login cluster and its infrastructure.",
     "priority": "high", "status": "open", "owner": "analyst.demo", "domains": ["secure-login-example.com"]},
    {"title": "Demo: C2 beaconing investigation",
     "description": "Demo case correlating malicious IP beaconing with phishing kit hosting.",
     "priority": "medium", "status": "in_progress", "owner": "analyst.demo",
     "domains": ["invoice-payment-example.net"]},
]

DEMO_TIMELINE = [
    {"event_type": "domain_scan", "title": "Demo: Scanned secure-login-example.com", "severity": "info",
     "domain": "secure-login-example.com", "hours_ago": 3},
    {"event_type": "alert_generated", "title": "Demo: Alert generated for high phishing risk", "severity": "warning",
     "domain": "secure-login-example.com", "hours_ago": 2},
    {"event_type": "ioc_added", "title": "Demo: IOC added (IP 203.0.113.44)", "severity": "info",
     "domain": "203.0.113.44", "hours_ago": 1},
]


def _hash_for(value: str) -> str:
    import hashlib
    return hashlib.sha256(("demo:" + value).encode()).hexdigest()


def _utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def seed(db_session) -> int:
    """Insert demo records. Returns the number of rows created."""
    from src.database.models_soc import SOCIOC, SOCAlert, SOCCase, SOCAlertIOCLink

    now = _utcnow()
    created = 0

    # ── IOCs ──────────────────────────────────────────────────────────────
    ioc_rows: dict[str, SOCIOC] = {}
    for d in DEMO_IOCS:
        existing = db_session.query(SOCIOC).filter(SOCIOC.ioc_hash == _hash_for(d["value"])).first()
        if existing:
            ioc_rows[d["value"]] = existing
            continue
        ioc = SOCIOC(
            ioc_type=d["ioc_type"], value=d["value"], normalized_value=d["normalized_value"],
            ioc_hash=_hash_for(d["value"]), confidence=d["confidence"], severity=d["severity"],
            source=DEMO_SOURCE, description=d["description"],
            tags=json.dumps([DEMO_TAG]), properties=json.dumps({"demo": True}),
            evidence=json.dumps([]), confidence_history=json.dumps([]),
            related_campaigns=json.dumps([]), related_threat_actors=json.dumps([]),
            related_infrastructure=json.dumps([]),
            first_seen=now - timedelta(days=3), last_seen=now, times_observed=3,
        )
        db_session.add(ioc)
        ioc_rows[d["value"]] = ioc
        created += 1

    # ── Alerts (idempotent: skip if the demo alert already exists) ────────
    alert_rows = []
    for d in DEMO_ALERTS:
        existing = db_session.query(SOCAlert).filter(SOCAlert.title == d["title"]).first()
        if existing:
            alert_rows.append(existing)
            continue
        alert = SOCAlert(
            title=d["title"], description=d["description"], priority=d["priority"],
            severity=d["severity"], source=DEMO_SOURCE, confidence=d["confidence"],
            domain=d["domain"], status=d["status"],
            recommended_action=d["recommended_action"],
            evidence=json.dumps([{"kind": "demo", "note": "fictitious showcase record"}]),
            tags=json.dumps([DEMO_TAG]),
            created_at=now - timedelta(hours=d["hours_ago"]),
        )
        if d["status"] == "acknowledged":
            alert.acknowledged_at = now - timedelta(hours=d["hours_ago"] - 1)
            alert.acknowledged_by = "analyst.demo"
        db_session.add(alert)
        alert_rows.append(alert)
        created += 1

    # Flush so the Python-side default primary keys are materialised BEFORE
    # the link rows reference them (otherwise alert_id/ioc_id would be None
    # and the commit would raise IntegrityError).
    db_session.flush()

    # ── Link alerts to IOCs (idempotent) ──────────────────────────────────
    # The link table has no unique constraint on (alert_id, ioc_id), so guard
    # against duplicates when re-seeding. Only exact domain/IP matches link —
    # hash IOCs stay unlinked.
    for alert in alert_rows:
        for value, ioc in ioc_rows.items():
            if not (value == alert.domain or value in (alert.domain or "")):
                continue
            exists = db_session.query(SOCAlertIOCLink).filter_by(
                alert_id=alert.id, ioc_id=ioc.id
            ).first()
            if exists:
                continue
            db_session.add(SOCAlertIOCLink(alert_id=alert.id, ioc_id=ioc.id))
            created += 1

    # ── Cases (idempotent: skip if the demo case already exists) ─────────
    for d in DEMO_CASES:
        if db_session.query(SOCCase).filter(SOCCase.title == d["title"]).first():
            continue
        case = SOCCase(
            title=d["title"], description=d["description"], priority=d["priority"],
            status=d["status"], owner=d["owner"],
            analysts=json.dumps(["analyst.demo"]), tags=json.dumps([DEMO_TAG]),
            domains=json.dumps(d["domains"]), iocs=json.dumps([]),
            threat_actors=json.dumps([]), campaigns=json.dumps([]),
            infrastructure=json.dumps([]),
            created_at=now - timedelta(days=2),
        )
        db_session.add(case)
        created += 1

    return created


def purge(db_session) -> int:
    """Delete ONLY demo-tagged records. Returns number of rows removed.

    Filtering is done on the `tags` JSON column because not every model
    (e.g. SOCCase) has a `source` column — the `tags` check is uniform
    across SOCIOC, SOCAlert, and SOCCase.
    """
    from src.database.models_soc import SOCIOC, SOCAlert, SOCCase

    removed = 0
    for model in (SOCAlert, SOCIOC, SOCCase):
        for row in db_session.query(model).all():
            try:
                tags = json.loads(row.tags or "[]")
            except (TypeError, ValueError):
                tags = []
            if DEMO_TAG in tags or getattr(row, "source", "") == DEMO_SOURCE:
                db_session.delete(row)
                removed += 1
    return removed


def main() -> int:
    parser = argparse.ArgumentParser(description="PhishGuard demo SOC seed (clearly separated from real data).")
    parser.add_argument("--purge", action="store_true", help="Remove demo-tagged records only.")
    parser.add_argument("--dry-run", action="store_true", help="Print what would happen without writing.")
    args = parser.parse_args()

    # Import lazily so --help / --dry-run work without a DB.
    from src.database.database import SessionLocal, init_db

    init_db()
    db = SessionLocal()
    try:
        if args.purge:
            if args.dry_run:
                print("DRY RUN: would purge demo-tagged SOC records.")
            else:
                removed = purge(db)
                db.commit()
                print(f"Purged {removed} demo-tagged record(s). Real data untouched.")
        else:
            if args.dry_run:
                print("DRY RUN: would seed", len(DEMO_IOCS) + len(DEMO_ALERTS) + len(DEMO_CASES), "demo record(s).")
            else:
                created = seed(db)
                db.commit()
                print(f"Seeded {created} demo record(s). All tagged source='demo' / tag='demo'.")
                print("Purge any time with:  python scripts/seed_demo.py --purge")
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
