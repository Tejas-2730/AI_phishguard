"""
PhishGuard Phase 1 — dev-database cleanup
==========================================
Removes the users and analyses created by Phase 1 validation runs from
the DEV database (backend/phishguard.db) so the developer's real data is
left untouched. Uses the ORM so relationship cascades clean child rows
(features, predictions, risk scores, SHAP, threat intel, alerts).

Run from the backend dir:
    cd backend && ../venv/Scripts/python.exe ../scripts/phase1_cleanup.py
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

TEST_EMAILS = [
    "phase1.engineer@example.com",
    "phase1.browser@example.com",
]

# Anonymous scans created by the validation runs (safe to remove).
TEST_ANON_URLS = [
    "https://google.com",
    "http://paypal-security-check.example.com",
]


async def main() -> None:
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from app.db.session import AsyncSessionFactory
    from app.models.analysis import URLAnalysis
    from app.models.user import User

    async with AsyncSessionFactory() as db:
        # 1. Test users (cascades their analyses + auth rows)
        users = (await db.execute(
            select(User).where(User.email.in_(TEST_EMAILS))
        )).scalars().all()
        for u in users:
            print(f"deleting test user: {u.email}")
            await db.delete(u)

        # 2. Anonymous test analyses (loaded with children for cascade)
        anas = (await db.execute(
            select(URLAnalysis)
            .options(
                selectinload(URLAnalysis.features),
                selectinload(URLAnalysis.risk_score),
                selectinload(URLAnalysis.predictions),
                selectinload(URLAnalysis.shap_explanations),
                selectinload(URLAnalysis.threat_intel),
                selectinload(URLAnalysis.alerts),
            )
            .where(
                URLAnalysis.url.in_(TEST_ANON_URLS),
                URLAnalysis.user_id.is_(None),
            )
        )).scalars().all()
        for a in anas:
            print(f"deleting anonymous test analysis: {a.url}")
            await db.delete(a)

        await db.commit()
        print("cleanup committed")

    # 3. Intel cache files for removed analyses
    cache_dir = Path(__file__).resolve().parents[1] / "backend" / "intel_cache"
    if cache_dir.exists():
        for f in cache_dir.glob("*.json"):
            try:
                f.unlink()
            except OSError:
                pass
        print("intel cache cleared")


if __name__ == "__main__":
    asyncio.run(main())
