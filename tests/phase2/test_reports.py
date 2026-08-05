"""PhishGuard Phase 2 — report generation tests.

Verifies every aggregate report endpoint returns the expected media type,
and that the per-analysis Excel workbook renders correctly (summary sheet
contains the URL).
"""

from __future__ import annotations

import asyncio
import io
import uuid

import pytest


def _content_type(headers: dict) -> str:
    return headers.get("content-type", "").split(";")[0].strip()


@pytest.mark.parametrize(
    "path, expected_ct, min_size",
    [
        ("/api/v1/reports/soc?period_hours=24", "application/pdf", 1000),
        ("/api/v1/reports/soc?period_hours=24&format=xlsx",
         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 1000),
        ("/api/v1/reports/soc?period_hours=24&format=csv", "text/csv", 50),
        ("/api/v1/reports/executive?period_hours=24", "application/pdf", 1000),
        ("/api/v1/reports/executive?period_hours=24&format=xlsx",
         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 1000),
        ("/api/v1/reports/threat?granularity=weekly", "application/pdf", 1000),
        ("/api/v1/reports/threat?granularity=monthly", "application/pdf", 1000),
        ("/api/v1/reports/risk-assessment?period_hours=24", "application/pdf", 1000),
        ("/api/v1/reports/compliance?period_hours=24", "application/pdf", 1000),
    ],
)
def test_aggregate_reports(client, path: str, expected_ct: str, min_size: int):
    r = client.get(path)
    assert r.status_code == 200, f"{path} → {r.text[:200]}"
    assert _content_type(r.headers) == expected_ct
    assert len(r.content) > min_size, f"{path} produced an empty report"


def test_report_content_disposition(client):
    r = client.get("/api/v1/reports/soc?period_hours=24")
    assert "attachment" in r.headers.get("content-disposition", "")
    assert "phishguard_soc_report.pdf" in r.headers.get("content-disposition", "")


def test_analysis_xlsx_workbook(client):
    """Create a minimal analysis record and render its Excel workbook."""
    from datetime import datetime, timezone

    from app.db.session import AsyncSessionFactory, engine
    from app.models.analysis import URLAnalysis
    from app.models.ml_models import RiskScore
    from app.services.report_service import ReportService

    # The TestClient ran its own event loop; drop stale pooled connections
    # before starting an isolated asyncio.run loop below.
    asyncio.run(engine.dispose())

    async def _seed() -> uuid.UUID:
        import hashlib

        async with AsyncSessionFactory() as db:
            url = "https://example.com/login"
            analysis = URLAnalysis(
                url=url,
                url_hash=hashlib.sha256(url.encode("utf-8")).hexdigest(),
                final_verdict="suspicious",
                confidence_score=0.72,
                status="completed",
                submitted_at=datetime.now(timezone.utc),
                processing_time_ms=1234,
            )
            db.add(analysis)
            await db.flush()
            db.add(RiskScore(
                analysis_id=analysis.id, score=72, band="high_risk",
                reasons=["recent domain registration", "missing HSTS"],
            ))
            await db.commit()
            return analysis.id

    analysis_id = asyncio.run(_seed())

    async def _render() -> bytes:
        async with AsyncSessionFactory() as db:
            analysis = (await db.execute(
                __import__("sqlalchemy").select(URLAnalysis).where(URLAnalysis.id == analysis_id)
            )).scalar_one()
            return await ReportService().analysis_xlsx(db, analysis)

    content = asyncio.run(_render())
    assert content[:2] == b"PK"  # xlsx zip magic

    # Parse the workbook and confirm the URL made it into the summary sheet
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(content))
    assert "Summary" in wb.sheetnames
    ws = wb["Summary"]
    urls = [c.value for row in ws.iter_rows() for c in row if isinstance(c.value, str) and "example.com" in c.value]
    assert urls, "URL not found in summary sheet"
