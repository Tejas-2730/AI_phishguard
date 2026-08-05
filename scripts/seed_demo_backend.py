"""
PhishGuard – Demo Mode: Backend Analysis Seed
===============================================
Populates the *backend* application database (the one served by the FastAPI
SOC + AI endpoints) with clearly fictitious demo records so the SOC command
center shows meaningful data during client demos, portfolio showcases, and
research presentations.

WHY THIS SCRIPT EXISTS
----------------------
The frontend SOC dashboard, knowledge graph, threat categories, geography,
and AI endpoints all read from the backend app database (app.models:
url_analysis, risk_scores, threat_intelligence_reports, soc_alerts, …).
``seed_demo.py`` seeds the separate enterprise-SOC database (src.database),
so it does NOT populate those dashboards. This script fills that gap.

SEPARATION GUARANTEES
---------------------
1. Every analysis uses a reserved ``.example.*`` URL (RFC 2606) so it is
   unambiguous demo data and can never be a real scanned site.
2. Every alert carries ``source="demo"``.
3. ``--purge`` removes ONLY the demo URL set and ``source='demo'`` alerts —
   real analyses, scores, and threat intel are never touched.
4. Seeding is idempotent: re-running skips records that already exist.
5. No ML inference, SHAP, or live threat-intel lookups are performed.

USAGE
-----
    python scripts/seed_demo_backend.py            # seed demo backend records
    python scripts/seed_demo_backend.py --purge    # remove demo records only
    python scripts/seed_demo_backend.py --dry-run  # preview without writing

Configuration comes from the backend env (backend/.env or PHISHGUARD_* env
vars) exactly like the API server. Point PHISHGUARD_DATABASE_URL at a demo
database to keep a demo deployment fully isolated.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"

# The backend app package lives under backend/; add it to sys.path.
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Load backend/.env if present so local runs work from the project root
# (pydantic-settings reads .env relative to CWD, which is the project root
# when this script is invoked via `python scripts/...`).
_ENV_FILE = BACKEND_DIR / ".env"
if _ENV_FILE.exists():
    for line in _ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))

# Ensure the SQLite file's parent directory exists (mirrors the behaviour of
# src/database/database.py) so a fresh demo DB path "just works".
_DB_URL = os.environ.get("PHISHGUARD_DATABASE_URL", "")
if _DB_URL.lower().startswith("sqlite"):
    _db_path = _DB_URL.split("///", 1)[-1].split("?", 1)[0]
    if _db_path and not _db_path.startswith(":"):
        try:
            Path(_db_path).parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass  # non-filesystem URL (e.g. :memory:); engine will surface issues

# ── Clearly fictitious demo dataset ─────────────────────────────────────────
# Reserved .example.* domains (RFC 2606) — never real sites.

DEMO_ANALYSES = [
    {
        "url": "https://demo-phishing-login.example.com/account/verify",
        "verdict": "phishing",
        "confidence": 0.94,
        "score": 87,
        "band": "high_risk",
        "ml_contribution": 41,
        "ti_contribution": 27,
        "heuristic_contribution": 19,
        "reasons": [
            "Hidden WHOIS +30", "Recent domain registration +20", "Blacklist match +30",
            "Phishing keywords in page +7",
        ],
        "ti_verdict": "malicious",
        "threat_count": 17,
        "sources_queried": 3,
        "vt_malicious": 14, "vt_suspicious": 3, "vt_harmless": 4, "vt_undetected": 9,
        "vt_categories": {"malicious": {"phishing": 9, "malware": 3, "deceptive": 2}},
        "gsb_unsafe": True, "gsb_threat": "SOCIAL_ENGINEERING", "gsb_platform": "ANY_PLATFORM",
        "ip": "203.0.113.44", "abuse_conf": 96, "abuse_reports": 214, "abuse_users": 61,
        "country": "US", "isp": "DemoHost LLC", "is_tor": False,
        "ssl_valid": False, "ssl_issuer": "CN=Demo Self-Signed CA", "ssl_org": "Demo Certificate Corp",
        "ssl_self_signed": True, "ssl_tls": "TLSv1.2",
        "whois_registrar": "Demo Registrars Inc", "whois_age_days": 6,
        "whois_country": "United States",
    },
    {
        "url": "https://demo-invoice-payment.example.net/billing/invoice",
        "verdict": "suspicious",
        "confidence": 0.82,
        "score": 58,
        "band": "medium_risk",
        "ml_contribution": 28,
        "ti_contribution": 18,
        "heuristic_contribution": 12,
        "reasons": ["Suspicious URL structure +20", "Low domain age +15", "No HTTPS +23"],
        "ti_verdict": "suspicious",
        "threat_count": 5,
        "sources_queried": 3,
        "vt_malicious": 4, "vt_suspicious": 2, "vt_harmless": 12, "vt_undetected": 12,
        "vt_categories": {"malicious": {"phishing": 2, "spam": 2}},
        "gsb_unsafe": True, "gsb_threat": "MALWARE", "gsb_platform": "WINDOWS",
        "ip": "198.51.100.7", "abuse_conf": 63, "abuse_reports": 58, "abuse_users": 19,
        "country": "RU", "isp": "Example Cloud OOO", "is_tor": False,
        "ssl_valid": True, "ssl_issuer": "CN=Let's Encrypt", "ssl_org": "Demo Secure CA",
        "ssl_self_signed": False, "ssl_tls": "TLSv1.3",
        "whois_registrar": "Demo Domains Ltd", "whois_age_days": 40,
        "whois_country": "Russia",
    },
    {
        "url": "https://demo-legit-shop.example.org/store",
        "verdict": "legitimate",
        "confidence": 0.91,
        "score": 18,
        "band": "safe",
        "ml_contribution": 6,
        "ti_contribution": 2,
        "heuristic_contribution": 10,
        "reasons": ["Known benign domain", "Valid SSL certificate"],
        "ti_verdict": "clean",
        "threat_count": 0,
        "sources_queried": 3,
        "vt_malicious": 0, "vt_suspicious": 0, "vt_harmless": 18, "vt_undetected": 12,
        "vt_categories": None,
        "gsb_unsafe": False, "gsb_threat": None, "gsb_platform": None,
        "ip": "203.0.113.9", "abuse_conf": 4, "abuse_reports": 1, "abuse_users": 1,
        "country": "DE", "isp": "Demo Web Services", "is_tor": False,
        "ssl_valid": True, "ssl_issuer": "CN=Example Root CA", "ssl_org": "Example Trust",
        "ssl_self_signed": False, "ssl_tls": "TLSv1.3",
        "whois_registrar": "Example Domains AG", "whois_age_days": 812,
        "whois_country": "Germany",
    },
]

DEMO_ALERTS = [
    {
        "title": "Demo: Phishing login page — demo-phishing-login.example.com",
        "description": "Demo alert. ML ensemble + threat intel flag this reserved demo domain as a credential-harvesting page.",
        "severity": "high", "priority": "high", "status": "new", "confidence": 0.94,
        "domain": "demo-phishing-login.example.com",
        "recommended_action": "Escalate for analyst review and block the domain.",
        # Explicit link to the demo analysis URL (no path reconstruction).
        "analysis_url": "https://demo-phishing-login.example.com/account/verify",
    },
    {
        "title": "Demo: Malware distribution — demo-invoice-payment.example.net",
        "description": "Demo alert. Google Safe Browsing reports malware hosted on this reserved demo domain.",
        "severity": "medium", "priority": "high", "status": "acknowledged", "confidence": 0.82,
        "domain": "demo-invoice-payment.example.net",
        "recommended_action": "Block the domain at the firewall / DNS level.",
        "analysis_url": "https://demo-invoice-payment.example.net/billing/invoice",
    },
]


def _host_from_url(url: str) -> str:
    from urllib.parse import urlparse
    return urlparse(url).hostname or url


def _utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


async def seed(db) -> int:
    """Insert demo records. Returns number of rows created."""
    from sqlalchemy import select
    from app.models.analysis import URLAnalysis
    from app.models.ml_models import RiskScore
    from app.models.soc import Alert
    from app.models.threat_intel import (
        ThreatIntelligenceReport, VirusTotalResult, SafeBrowsingResult,
        AbuseIPDBResult, SSLResult, WHOISResult,
    )

    now = _utcnow()
    created = 0
    url_to_analysis: dict[str, URLAnalysis] = {}

    for d in DEMO_ANALYSES:
        existing = (await db.execute(
            select(URLAnalysis).where(URLAnalysis.url == d["url"])
        )).scalar_one_or_none()
        if existing:
            url_to_analysis[d["url"]] = existing
            continue

        analysis = URLAnalysis(
            url=d["url"],
            url_hash=_hash_for(d["url"]),
            status="completed",
            final_verdict=d["verdict"],
            confidence_score=d["confidence"],
            submitted_at=now - timedelta(hours=26),
            completed_at=now - timedelta(hours=26),
            processing_time_ms=812,
            is_cached=False,
        )
        db.add(analysis)
        await db.flush()  # materialize analysis.id for FKs

        db.add(RiskScore(
            analysis_id=analysis.id,
            score=d["score"], band=d["band"],
            ml_contribution=d["ml_contribution"],
            ti_contribution=d["ti_contribution"],
            heuristic_contribution=d["heuristic_contribution"],
            reasons=d["reasons"],
        ))

        ti = ThreatIntelligenceReport(
            analysis_id=analysis.id,
            overall_verdict=d["ti_verdict"],
            threat_count=d["threat_count"],
            sources_queried=d["sources_queried"],
        )
        db.add(ti)
        await db.flush()  # materialize ti.id for vendor FK rows

        db.add(VirusTotalResult(
            report_id=ti.id,
            scan_id=f"demo-{_hash_for(d['url'])[:12]}",
            malicious_count=d["vt_malicious"], suspicious_count=d["vt_suspicious"],
            harmless_count=d["vt_harmless"], undetected_count=d["vt_undetected"],
            categories=d["vt_categories"],
        ))
        db.add(SafeBrowsingResult(
            report_id=ti.id,
            is_unsafe=d["gsb_unsafe"], threat_type=d["gsb_threat"],
            platform_type=d["gsb_platform"], match_count=1,
        ))
        db.add(AbuseIPDBResult(
            report_id=ti.id,
            ip_address=d["ip"],
            abuse_confidence_score=d["abuse_conf"],
            total_reports=d["abuse_reports"], distinct_users=d["abuse_users"],
            country_code=d["country"], isp=d["isp"], is_tor=d["is_tor"],
        ))
        db.add(SSLResult(
            report_id=ti.id,
            is_valid=d["ssl_valid"], issuer=d["ssl_issuer"], issuer_org=d["ssl_org"],
            subject=f"CN={_host_from_url(d['url'])}",
            valid_from=now.date() - timedelta(days=90), valid_until=now.date() + timedelta(days=275),
            is_self_signed=d["ssl_self_signed"], is_wildcard=False,
            tls_version=d["ssl_tls"],
        ))
        db.add(WHOISResult(
            report_id=ti.id,
            registrar=d["whois_registrar"],
            registration_date=now.date() - timedelta(days=d["whois_age_days"]),
            expiry_date=now.date() + timedelta(days=365),
            domain_age_days=d["whois_age_days"],
            registrant_country=d["whois_country"],
        ))

        url_to_analysis[d["url"]] = analysis
        created += 1

    # ── Alerts (source='demo') tied to demo analyses ─────────────────────
    for d in DEMO_ALERTS:
        exists = (await db.execute(
            select(Alert).where(Alert.title == d["title"], Alert.source == "demo")
        )).scalar_one_or_none()
        if exists:
            continue
        # Fail fast if the demo dataset drifts: a missing link means the alert
        # would silently insert with analysis_id=None.
        assert d["analysis_url"] in url_to_analysis, (
            f"DEMO_ALERTS references unknown analysis_url: {d['analysis_url']}"
        )
        analysis = url_to_analysis[d["analysis_url"]]
        db.add(Alert(
            title=d["title"], description=d["description"],
            severity=d["severity"], priority=d["priority"], status=d["status"],
            confidence=d["confidence"], domain=d["domain"], source="demo",
            recommended_action=d["recommended_action"],
            analysis_id=analysis.id,
        ))
        created += 1

    await db.commit()
    return created


async def purge(db) -> int:
    """Delete ONLY demo records (reserved .example.* URLs + source='demo').

    Child rows are removed explicitly (bottom-up) rather than relying on ORM
    delete cascade, so the demo rows are fully removed even if a relationship
    lacks a cascade config or the DB driver does not enforce FK cascades.
    """
    from sqlalchemy import select
    from app.models.analysis import URLAnalysis
    from app.models.ml_models import RiskScore
    from app.models.soc import Alert
    from app.models.threat_intel import (
        ThreatIntelligenceReport, VirusTotalResult, SafeBrowsingResult,
        AbuseIPDBResult, SSLResult, WHOISResult,
    )

    removed = 0
    demo_urls = [d["url"] for d in DEMO_ANALYSES]

    analyses = (await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.in_(demo_urls))
    )).scalars().all()
    analysis_ids = [a.id for a in analyses]

    if analysis_ids:
        # Threat-intel vendor results (bottom of the hierarchy) first.
        ti_rows = (await db.execute(
            select(ThreatIntelligenceReport).where(
                ThreatIntelligenceReport.analysis_id.in_(analysis_ids)
            )
        )).scalars().all()
        ti_ids = [t.id for t in ti_rows]
        for model in (VirusTotalResult, SafeBrowsingResult, AbuseIPDBResult, SSLResult, WHOISResult):
            rows = (await db.execute(
                select(model).where(model.report_id.in_(ti_ids))
            )).scalars().all()
            for r in rows:
                await db.delete(r)
                removed += 1
        for t in ti_rows:
            await db.delete(t)
            removed += 1
        for r in (await db.execute(
            select(RiskScore).where(RiskScore.analysis_id.in_(analysis_ids))
        )).scalars().all():
            await db.delete(r)
            removed += 1

    # Alerts (source='demo') — including any linked to demo analyses.
    alerts = (await db.execute(
        select(Alert).where(Alert.source == "demo")
    )).scalars().all()
    for a in alerts:
        await db.delete(a)
        removed += 1

    for a in analyses:
        await db.delete(a)
        removed += 1

    await db.commit()
    return removed


def _hash_for(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode()).hexdigest()


async def _run(args) -> int:
    from app.db.base import Base
    from app.db.session import AsyncSessionFactory, engine

    # Import every model module EXPLICITLY so the tables are registered on
    # Base.metadata BEFORE create_all runs. Relying on `import app.models`
    # is not safe: if app/models/__init__.py is empty, metadata is empty and
    # create_all silently creates nothing (first INSERT then fails on a
    # fresh DB).
    import app.models.analysis  # noqa: F401
    import app.models.ml_models  # noqa: F401
    import app.models.soc  # noqa: F401
    import app.models.threat_intel  # noqa: F401

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        async with AsyncSessionFactory() as db:
            if args.purge:
                if args.dry_run:
                    print("DRY RUN: would purge demo backend records (.example.* URLs + source='demo').")
                else:
                    removed = await purge(db)
                    print(f"Purged {removed} demo backend record(s). Real data untouched.")
            else:
                if args.dry_run:
                    total = len(DEMO_ANALYSES) + len(DEMO_ALERTS)
                    print(f"DRY RUN: would seed {total} demo backend record(s) (3 scans + 2 alerts).")
                else:
                    created = await seed(db)
                    # Each analysis creates 7 rows: risk score + TI report + 5
                    # vendor rows (VT, GSB, AbuseIPDB, SSL, WHOIS).
                    rows_per_analysis = 7
                    total_rows = (len(DEMO_ANALYSES) * rows_per_analysis
                                  + len(DEMO_ANALYSES) + len(DEMO_ALERTS))
                    print(f"Seeded {created} top-level demo record(s) ({len(DEMO_ANALYSES)} scans + "
                          f"{len(DEMO_ALERTS)} alerts; {total_rows} rows across 9 tables). "
                          f"All scans use reserved .example.* domains; alerts carry source='demo'.")
                    print("Purge any time with:  python scripts/seed_demo_backend.py --purge")
    finally:
        await engine.dispose()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PhishGuard demo backend seed (SOC dashboard / graph / AI showcase data)."
    )
    parser.add_argument("--purge", action="store_true", help="Remove demo backend records only.")
    parser.add_argument("--dry-run", action="store_true", help="Print what would happen without writing.")
    args = parser.parse_args()

    import asyncio
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())
