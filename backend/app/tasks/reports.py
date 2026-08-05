"""
PhishGuard – Report Generation Tasks
======================================
Renders aggregate reports (PDF/XLSX/CSV) off the request path so slow
reportlab/openpyxl work never blocks the API.

Supported kinds (map directly to ReportService methods):
  soc | executive | threat | risk | compliance  (PDF)
  soc_xlsx | executive_xlsx                      (XLSX)
  soc_csv                                       (CSV)
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from app.celery_app import celery_app

logger = logging.getLogger(__name__)

# (kind → (method_name, default_hours))
_REPORT_METHODS: dict[str, tuple[str, int]] = {
    "soc":              ("soc_report", 168),
    "executive":        ("executive_report", 720),
    "threat":           ("threat_report", 168),
    "risk":             ("risk_assessment", 168),
    "compliance":       ("compliance_report", 720),
    "soc_xlsx":         ("soc_report_xlsx", 168),
    "executive_xlsx":   ("executive_report_xlsx", 720),
    "soc_csv":          ("soc_report_csv", 168),
}


async def _render(kind: str, hours: int) -> bytes:
    """Render the report bytes using a fresh async DB session."""
    from app.db.session import AsyncSessionFactory
    from app.services.report_service import ReportService

    if kind not in _REPORT_METHODS:
        raise ValueError(
            f"Unknown report kind '{kind}'. Supported: {sorted(_REPORT_METHODS)}"
        )
    method_name, default_hours = _REPORT_METHODS[kind]
    hours = hours or default_hours

    service = ReportService()
    async with AsyncSessionFactory() as session:
        method = getattr(service, method_name)
        return await method(session, hours)


def generate_report(kind: str, hours: int = 0, output_dir: str = "reports") -> dict[str, Any]:
    """
    Render a report and write it to disk under ``output_dir``.

    Returns metadata about the produced file (path, size, kind).
    """
    data = asyncio.run(_render(kind, hours))

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    ext = "xlsx" if "xlsx" in kind else ("csv" if "csv" in kind else "pdf")
    from datetime import datetime, timezone
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = out_dir / f"phishguard_{kind}_{stamp}.{ext}"
    path.write_bytes(data)

    logger.info("Report rendered: kind=%s bytes=%d path=%s", kind, len(data), path)
    return {
        "kind": kind,
        "file_path": str(path),
        "file_size_bytes": len(data),
        "rendered_at": datetime.now(timezone.utc).isoformat(),
    }


@celery_app.task(name="phishguard.generate_report")
def generate_report_task(kind: str, hours: int = 0, output_dir: str = "reports") -> dict[str, Any]:
    """Celery entry point for background report generation."""
    return generate_report(kind, hours=hours, output_dir=output_dir)
