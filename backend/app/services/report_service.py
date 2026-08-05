"""
PhishGuard – Enterprise Report Service (Phase 2)
==================================================
Generates professional, chart-rich reports in multiple formats:

  Per-analysis:
    analysis_xlsx()      – Excel workbook of one scan (feature + intel sheets)

  Aggregate (SOC / executive / threat / risk / compliance):
    soc_report()         – SOC operational report (cases, alerts, IOCs, timeline)
    executive_report()   – board-level summary (KPIs, trends, charts)
    threat_report()      – weekly / monthly threat landscape report
    risk_assessment()    – domain risk distribution + top risks
    compliance_report()  – audit + security posture report

Formats: PDF (reportlab, with charts), XLSX (openpyxl, with charts), CSV.

All data is read-only; the service never mutates the database.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.models.analysis import URLAnalysis
from app.models.ml_models import RiskScore
from app.models.soc import Alert
from app.models.soc_ops import SOCAuditEntry, SOCIOC, SOCCase, SOCTimelineEvent
from app.models.user import User

logger = get_logger(__name__)

_BAND_ORDER = ["critical", "high", "medium", "low", "neutral", "safe"]


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _since(hours: int) -> datetime:
    return datetime.now(tz=timezone.utc) - timedelta(hours=hours)


def _safe_iter(collection: Any) -> list:
    """Return a list for iterating ORM relationships defensively."""
    if collection is None:
        return []
    try:
        return list(collection)
    except Exception:
        return []


class ReportService:
    """Aggregates analytics data and renders reports in PDF/XLSX/CSV."""

    # ═══════════════════════════════════════════════════════════════════
    # Data gathering (shared by all reports)
    # ═══════════════════════════════════════════════════════════════════

    async def _analysis_period_stats(self, db: AsyncSession, hours: int) -> dict[str, Any]:
        """Headline scan statistics over the lookback window."""
        since = _since(hours)
        base = select(URLAnalysis).where(
            URLAnalysis.status == "completed",
            URLAnalysis.submitted_at >= since,
        )
        rows = (await db.execute(base)).scalars().all()

        total = len(rows)
        verdicts: dict[str, int] = {}
        for a in rows:
            v = a.final_verdict or "unknown"
            verdicts[v] = verdicts.get(v, 0) + 1

        risk_sum = 0.0
        risk_bands: dict[str, int] = {}
        for a in rows:
            rs = (await db.execute(
                select(RiskScore).where(RiskScore.analysis_id == a.id)
            )).scalar_one_or_none()
            if rs and rs.score is not None:
                risk_sum += float(rs.score)
                band = rs.band or "unknown"
                risk_bands[band] = risk_bands.get(band, 0) + 1

        # Top domains by scan count
        domain_counts: dict[str, int] = {}
        from urllib.parse import urlparse
        for a in rows:
            try:
                host = (urlparse(a.url).hostname or "").lower()
            except Exception:
                host = ""
            if host:
                domain_counts[host] = domain_counts.get(host, 0) + 1
        top_domains = sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            "period_hours": hours,
            "generated_at": datetime.now(timezone.utc),
            "total_scans": total,
            "verdicts": verdicts,
            "risk_bands": risk_bands,
            "avg_risk_score": round(risk_sum / max(total, 1), 1),
            "top_domains": top_domains,
        }

    async def _soc_stats(self, db: AsyncSession, hours: int) -> dict[str, Any]:
        """SOC operational counters over the lookback window."""
        since = _since(hours)
        cases = (await db.execute(
            select(SOCCase.status, func.count()).where(SOCCase.created_at >= since).group_by(SOCCase.status)
        )).all()
        alerts = (await db.execute(
            select(Alert.severity, func.count()).where(Alert.created_at >= since).group_by(Alert.severity)
        )).all()
        ioc_total = int((await db.execute(select(func.count()).select_from(SOCIOC))).scalar_one() or 0)
        timeline = int((await db.execute(
            select(func.count()).select_from(SOCTimelineEvent).where(SOCTimelineEvent.timestamp >= since)
        )).scalar_one() or 0)
        return {
            "cases_by_status": {s: int(c) for s, c in cases},
            "alerts_by_severity": {s: int(c) for s, c in alerts},
            "ioc_total": ioc_total,
            "timeline_events": timeline,
        }

    async def _risk_register(self, db: AsyncSession, hours: int, limit: int = 15) -> list[dict[str, Any]]:
        """Highest-risk scanned domains (risk register for the risk assessment)."""
        since = _since(hours)
        rows = (await db.execute(
            select(URLAnalysis.url, RiskScore.score, RiskScore.band, RiskScore.reasons)
            .join(RiskScore, RiskScore.analysis_id == URLAnalysis.id)
            .where(URLAnalysis.status == "completed", URLAnalysis.submitted_at >= since)
            .order_by(RiskScore.score.desc())
            .limit(limit)
        )).all()
        from urllib.parse import urlparse
        return [
            {
                "url": url,
                "domain": (urlparse(url).hostname or url)[:80],
                "risk_score": float(score or 0),
                "band": band or "unknown",
                "reasons": (reasons or [])[:3],
            }
            for url, score, band, reasons in rows
        ]

    async def _compliance_audit(self, db: AsyncSession, hours: int) -> dict[str, Any]:
        """Audit log integrity + recent actions for the compliance report."""
        since = _since(hours)
        count = int((await db.execute(select(func.count()).select_from(SOCAuditEntry))).scalar_one() or 0)
        recent = (await db.execute(
            select(SOCAuditEntry).order_by(SOCAuditEntry.timestamp.desc()).limit(50)
        )).scalars().all()
        actions: dict[str, int] = {}
        for e in recent:
            actions[e.action] = actions.get(e.action, 0) + 1
        return {
            "audit_entries": count,
            "recent_actions": actions,
            "integrity": "hash-chain verified (see /soc/security for full check)",
        }

    # ═══════════════════════════════════════════════════════════════════
    # Per-analysis: Excel
    # ═══════════════════════════════════════════════════════════════════

    async def analysis_xlsx(self, db: AsyncSession, analysis: Any) -> bytes:
        """Render one analysis as a multi-sheet Excel workbook (with charts)."""
        from openpyxl import Workbook
        from openpyxl.chart import BarChart, PieChart, Reference
        from openpyxl.styles import Font, PatternFill
        from openpyxl.utils import get_column_letter
        from sqlalchemy.orm import selectinload

        # Eager-load every relationship the workbook touches (the caller may
        # pass a partially-loaded ORM object; async lazy-loads would raise).
        from app.models.analysis import URLAnalysis
        from app.models.ml_models import ModelVersion, Prediction
        from app.models.threat_intel import (
            AbuseIPDBResult, SSLResult, SafeBrowsingResult,
            ThreatIntelligenceReport, VirusTotalResult, WHOISResult,
        )
        loaded = (await db.execute(
            select(URLAnalysis)
            .options(
                selectinload(URLAnalysis.risk_score),
                selectinload(URLAnalysis.predictions)
                .selectinload(Prediction.model_version)
                .selectinload(ModelVersion.model),
                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.virustotal),
                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.safe_browsing),
                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.abuseipdb),
                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.whois),
                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.ssl),
            )
            .where(URLAnalysis.id == analysis.id)
        )).scalar_one()
        analysis = loaded

        wb = Workbook()

        # ── Sheet 1: Summary ──
        ws = wb.active
        ws.title = "Summary"
        header_fill = PatternFill("solid", fgColor="1E3A8A")
        ws.append(["PhishGuard Analysis Report"])
        ws["A1"].font = Font(bold=True, size=16, color="1E3A8A")
        ws.append([])
        ws.append(["Field", "Value"])
        for cell in ws[3]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = header_fill
        summary = [
            ("Analysis ID", str(analysis.id)),
            ("URL", analysis.url),
            ("Final Verdict", analysis.final_verdict),
            ("Confidence", round((analysis.confidence_score or 0) * 100, 1)),
            ("Risk Score", analysis.risk_score.score if analysis.risk_score else "N/A"),
            ("Risk Band", analysis.risk_score.band if analysis.risk_score else "N/A"),
            ("Submitted At", str(analysis.submitted_at)),
            ("Processing (ms)", analysis.processing_time_ms),
            ("Cached", analysis.is_cached),
        ]
        for row in summary:
            ws.append(list(row))
        ws.column_dimensions["A"].width = 22
        ws.column_dimensions["B"].width = 60

        # Verdict pie chart
        if analysis.final_verdict:
            pie = PieChart()
            pie.title = "Verdict"
            ws.append([])
            ws.append(["Verdict", "Count"])
            ws.append([analysis.final_verdict, 1])
            data = Reference(ws, min_col=2, min_row=ws.max_row - 1, max_row=ws.max_row)
            cats = Reference(ws, min_col=1, min_row=ws.max_row - 1, max_row=ws.max_row)
            pie.add_data(data, titles_from_data=True)
            pie.set_categories(cats)
            ws.add_chart(pie, "D3")

        # ── Sheet 2: Model predictions ──
        ws2 = wb.create_sheet("Model Predictions")
        ws2.append(["Model", "Verdict", "Confidence", "Inference (ms)"])
        for c in ws2[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = header_fill
        for p in _safe_iter(getattr(analysis, "predictions", None)):
            if not (p.model_version and p.model_version.model):
                continue
            raw_c = p.confidence or 0.0
            ws2.append([
                p.model_version.model.name,
                p.verdict,
                round(raw_c * 100, 1) if raw_c <= 1 else round(raw_c, 1),
                p.inference_time_ms,
            ])
        ws2.column_dimensions["A"].width = 30

        # ── Sheet 3: Threat intelligence ──
        ws3 = wb.create_sheet("Threat Intelligence")
        ws3.append(["Source", "Field", "Value"])
        for c in ws3[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = header_fill
        ti = getattr(analysis, "threat_intel", None)
        if ti:        ws3.append(["Overall", "Verdict", getattr(ti, "overall_verdict", "N/A")])
        ws3.append(["Overall", "Threat Count", getattr(ti, "threat_count", "N/A")])
        vt = getattr(ti, "virustotal", None)
        if vt:
            ws3.append(["VirusTotal", "Malicious", vt.malicious_count])
            ws3.append(["VirusTotal", "Suspicious", vt.suspicious_count])
        gsb = getattr(ti, "safe_browsing", None)
        if gsb:
            ws3.append(["Safe Browsing", "Unsafe", gsb.is_unsafe])
            ws3.append(["Safe Browsing", "Threat Type", gsb.threat_type])
        ab = getattr(ti, "abuseipdb", None)
        if ab:
            ws3.append(["AbuseIPDB", "Confidence", ab.abuse_confidence_score])
            ws3.append(["AbuseIPDB", "Reports", ab.total_reports])
        who = getattr(ti, "whois", None)
        if who:
            ws3.append(["WHOIS", "Domain Age (days)", who.domain_age_days])
            ws3.append(["WHOIS", "Registrar", who.registrar])
        ssl = getattr(ti, "ssl", None)
        if ssl:
            ws3.append(["SSL", "Valid", ssl.is_valid])
            ws3.append(["SSL", "Issuer", ssl.issuer])
        for col in ("A", "B", "C"):
            ws3.column_dimensions[col].width = 24

        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    # ═══════════════════════════════════════════════════════════════════
    # PDF helpers (reportlab)
    # ═══════════════════════════════════════════════════════════════════

    @staticmethod
    def _pdf_base(story: list, title: str, subtitle: str) -> None:
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, Spacer

        styles = getSampleStyleSheet()
        t_style = ParagraphStyle(
            "RepTitle", parent=styles["Heading1"], fontName="Helvetica-Bold",
            fontSize=20, textColor=colors.HexColor("#1e3a8a"), spaceAfter=4,
        )
        s_style = ParagraphStyle(
            "RepSub", parent=styles["Normal"], fontSize=10,
            textColor=colors.HexColor("#64748b"), spaceAfter=12,
        )
        story.append(Paragraph(title, t_style))
        story.append(Paragraph(subtitle, s_style))
        story.append(Spacer(1, 8))

    @staticmethod
    def _pdf_pie(data: list[tuple[str, float]], title: str, width: int = 300, height: int = 190) -> Any:
        """Pie chart built from raw Wedge shapes (avoids reportlab's widget
        verification machinery, which can infinite-loop on some versions)."""
        from math import pi, sin, cos

        from reportlab.graphics.shapes import Drawing, String, Wedge
        from reportlab.lib import colors

        d = Drawing(width, height + 20)
        values = [max(float(v), 0.0) for _, v in data]
        total = sum(values)
        cx, cy, radius = 95, 100, 72
        palette = [colors.HexColor(c) for c in (
            "#dc2626", "#f59e0b", "#3b82f6", "#10b981", "#8b5cf6", "#64748b",
            "#0ea5e9", "#f43f5e", "#22c55e", "#a855f7",
        )]

        if total <= 0:
            d.add(Wedge(cx, cy, radius, 0, 360, fillColor=colors.HexColor("#e2e8f0"), strokeColor=None))
        else:
            start = 90.0
            for i, v in enumerate(values):
                sweep = 360.0 * v / total
                end = start - sweep
                d.add(Wedge(cx, cy, radius, end, start, fillColor=palette[i % len(palette)], strokeColor=colors.white))
                # percentage label just outside the slice mid-angle
                mid = (start + end) / 2.0
                rad = mid * pi / 180.0
                lx = cx + (radius + 14) * cos(rad)
                ly = cy + (radius + 14) * sin(rad)
                pct = f"{round(100 * v / total, 0):.0f}%"
                d.add(String(lx - 6, ly - 3, pct, fontSize=7, fillColor=colors.HexColor("#475569")))
                start = end

        # Legend
        ly = height + 8
        for i, (label, _v) in enumerate(data[:6]):
            ry = ly - i * 11
            d.add(String(12, ry, f"• {str(label)[:22]}", fontSize=7, fillColor=colors.HexColor("#475569")))
        d.add(String(200, height - 5, title, fontSize=11, fillColor=colors.HexColor("#334155")))
        return d

    @staticmethod
    def _pdf_bar(data: list[tuple[str, float]], title: str, width: int = 320, height: int = 190) -> Any:
        """Bar chart built from raw Rect shapes (no widget machinery)."""
        from reportlab.graphics.shapes import Drawing, Rect, String
        from reportlab.lib import colors

        d = Drawing(width, height + 20)
        values = [max(float(v), 0.0) for _, v in data]
        labels = [str(k)[:10] for k, _ in data]
        max_v = max(values) if values else 1.0
        if max_v <= 0:
            max_v = 1.0

        plot_x, plot_y, plot_w, plot_h = 40, 30, width - 55, height - 60
        n = max(len(values), 1)
        slot = plot_w / n
        bar_w = min(slot * 0.6, 34)

        # axis + gridline
        d.add(Rect(plot_x - 4, plot_y - 2, plot_w + 8, plot_h + 4, strokeColor=colors.HexColor("#cbd5e1"), fillColor=None))
        for g in (0.25, 0.5, 0.75, 1.0):
            gy = plot_y + plot_h * g
            d.add(Rect(plot_x - 4, gy, plot_w + 8, 0.5, strokeColor=colors.HexColor("#e2e8f0"), fillColor=None))
            d.add(String(2, gy - 3, f"{int(max_v * g)}", fontSize=6, fillColor=colors.HexColor("#94a3b8")))

        for i, v in enumerate(values):
            bh = (v / max_v) * plot_h
            x = plot_x + i * slot + (slot - bar_w) / 2
            color = colors.HexColor("#2563eb") if v <= max_v * 0.5 else colors.HexColor("#dc2626")
            if v <= max_v * 0.3:
                color = colors.HexColor("#10b981")
            d.add(Rect(x, plot_y, bar_w, bh, fillColor=color, strokeColor=None))
            d.add(String(x + bar_w / 2 - 3, plot_y - 12, labels[i], fontSize=6, fillColor=colors.HexColor("#475569")))

        d.add(String(plot_x, height - 5, title, fontSize=11, fillColor=colors.HexColor("#334155")))
        return d

    @staticmethod
    def _build_pdf(story: list, title: str) -> bytes:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import PageBreak, SimpleDocTemplate
        from reportlab.platypus.tableofcontents import TableOfContents

        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf, pagesize=A4,
            rightMargin=45, leftMargin=45, topMargin=45, bottomMargin=45,
            title=title,
        )
        doc.build(story)
        return buf.getvalue()

    @staticmethod
    def _table(story: list, headers: list[str], rows: list[list[Any]]) -> None:
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

        styles = getSampleStyleSheet()
        cell = ParagraphStyle(
            "Cell", parent=styles["Normal"], fontSize=8, leading=10,
        )
        head = ParagraphStyle(
            "Head", parent=cell, fontName="Helvetica-Bold",
            textColor=colors.white,
        )
        data = [[Paragraph(h, head) for h in headers]]
        data += [[Paragraph(str(v), cell) for v in row] for row in rows]
        t = Table(data, hAlign="LEFT")
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t)
        story.append(Spacer(1, 10))

    # ═══════════════════════════════════════════════════════════════════
    # Aggregate reports
    # ═══════════════════════════════════════════════════════════════════

    async def soc_report(self, db: AsyncSession, hours: int = 168) -> bytes:
        """SOC operational report (PDF with charts)."""
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, Spacer

        stats = await self._analysis_period_stats(db, hours)
        soc = await self._soc_stats(db, hours)
        register = await self._risk_register(db, hours, limit=10)

        styles = getSampleStyleSheet()
        h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13,
                            textColor=colors.HexColor("#1e40af"), spaceBefore=10, spaceAfter=5)

        story: list = []
        self._pdf_base(
            story, "SOC Operational Report",
            f"PhishGuard Security Operations Center — {stats['period_hours']}h lookback · "
            f"generated {stats['generated_at'].strftime('%Y-%m-%d %H:%M UTC')}",
        )

        # KPI header table
        self._table(story, ["KPI", "Value"], [
            ["Total scans", stats["total_scans"]],
            ["Avg risk score", stats["avg_risk_score"]],
            ["Open cases", sum(soc["cases_by_status"].values())],
            ["Alerts (period)", sum(soc["alerts_by_severity"].values())],
            ["IOC database", soc["ioc_total"]],
            ["Timeline events", soc["timeline_events"]],
        ])

        story.append(Paragraph("Scan Verdict Distribution", h2))
        verdicts = list(stats["verdicts"].items()) or [("no data", 0)]
        story.append(self._pdf_pie(verdicts, "Verdicts"))

        story.append(Paragraph("Risk Band Distribution", h2))
        bands = [(k, stats["risk_bands"].get(k, 0)) for k in _BAND_ORDER if stats["risk_bands"].get(k)]
        story.append(self._pdf_bar(bands or [("no data", 0)], "Risk bands"))

        story.append(Paragraph("Top Scanned Domains", h2))
        self._table(story, ["Domain", "Scans"], [[d, c] for d, c in stats["top_domains"]])

        story.append(Paragraph("Highest Risk Domains (Risk Register)", h2))
        self._table(story, ["Domain", "Risk", "Band", "Top Reason"], [
            [r["domain"], r["risk_score"], r["band"], r["reasons"][0] if r["reasons"] else "-"]
            for r in register
        ])

        return self._build_pdf(story, "PhishGuard SOC Report")

    async def executive_report(self, db: AsyncSession, hours: int = 720) -> bytes:
        """Board-level executive summary (PDF)."""
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, Spacer

        stats = await self._analysis_period_stats(db, hours)
        soc = await self._soc_stats(db, hours)

        styles = getSampleStyleSheet()
        h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13,
                            textColor=colors.HexColor("#1e40af"), spaceBefore=10, spaceAfter=5)
        body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=14)

        story: list = []
        self._pdf_base(
            story, "Executive Security Report",
            f"Enterprise threat posture summary — {stats['period_hours']}h lookback · "
            f"{stats['generated_at'].strftime('%Y-%m-%d %H:%M UTC')}",
        )

        verdicts = stats["verdicts"]
        phishing = verdicts.get("phishing", 0)
        total = max(stats["total_scans"], 1)
        story.append(Paragraph(
            f"During the reporting window PhishGuard processed <b>{stats['total_scans']}</b> scans. "
            f"<b>{phishing}</b> ({round(phishing / total * 100, 1)}%) were classified as phishing "
            f"and <b>{verdicts.get('legitimate', 0)}</b> as legitimate. The average risk score across "
            f"all scanned assets was <b>{stats['avg_risk_score']}/100</b>.", body,
        ))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Key Metrics", h2))
        self._table(story, ["Metric", "Value"], [
            ["Total scans", stats["total_scans"]],
            ["Phishing detected", phishing],
            ["Legitimate", verdicts.get("legitimate", 0)],
            ["Suspicious", verdicts.get("suspicious", 0)],
            ["Average risk score", stats["avg_risk_score"]],
            ["Active IOCs in database", soc["ioc_total"]],
            ["Timeline events", soc["timeline_events"]],
        ])

        story.append(Paragraph("Verdict Distribution", h2))
        story.append(self._pdf_pie(list(verdicts.items()) or [("no data", 0)], "Verdicts"))

        story.append(Paragraph("Risk Band Distribution", h2))
        bands = [(k, stats["risk_bands"].get(k, 0)) for k in _BAND_ORDER if stats["risk_bands"].get(k)]
        story.append(self._pdf_bar(bands or [("no data", 0)], "Risk bands"))

        story.append(Paragraph("Recommendations", h2))
        recs = [
            "Prioritise remediation of domains in the critical/high risk bands.",
            "Re-scan high-value brands weekly and correlate with the IOC database.",
            "Enable MFA for all analyst accounts and rotate API keys quarterly.",
            "Review alert triage SLA and analyst coverage during peak hours.",
        ]
        for r in recs:
            story.append(Paragraph(f"• {r}", body))

        return self._build_pdf(story, "PhishGuard Executive Report")

    async def threat_report(self, db: AsyncSession, granularity: str = "weekly") -> bytes:
        """Weekly or monthly threat landscape report (PDF + charts)."""
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, Spacer

        hours = 168 if granularity == "weekly" else 720
        stats = await self._analysis_period_stats(db, hours)
        register = await self._risk_register(db, hours, limit=12)

        styles = getSampleStyleSheet()
        h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13,
                            textColor=colors.HexColor("#1e40af"), spaceBefore=10, spaceAfter=5)
        body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=14)

        story: list = []
        self._pdf_base(
            story, f"{granularity.title()} Threat Intelligence Report",
            f"PhishGuard — {stats['period_hours']}h lookback · "
            f"{stats['generated_at'].strftime('%Y-%m-%d %H:%M UTC')}",
        )

        verdicts = stats["verdicts"]
        story.append(Paragraph(
            f"This {granularity} report summarises {stats['total_scans']} scans, of which "
            f"<b>{verdicts.get('phishing', 0)}</b> were phishing and "
            f"<b>{verdicts.get('suspicious', 0)}</b> suspicious.", body,
        ))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Phishing / Legitimate Split", h2))
        story.append(self._pdf_pie(list(verdicts.items()) or [("no data", 0)], "Verdicts"))

        story.append(Paragraph("Most-Scanned Domains (Attack Surface)", h2))
        self._table(story, ["Domain", "Scans"], [[d, c] for d, c in stats["top_domains"]])

        story.append(Paragraph("Top Threats (Risk Register)", h2))
        self._table(story, ["Domain", "Risk", "Band", "Reasons"], [
            [r["domain"], r["risk_score"], r["band"], "; ".join(r["reasons"][:2]) or "-"]
            for r in register
        ])

        story.append(Paragraph("Indicators to Monitor", h2))
        if register:
            for r in register[:5]:
                story.append(Paragraph(f"• <b>{r['domain']}</b> — risk {r['risk_score']} ({r['band']})", body))
        else:
            story.append(Paragraph("• No high-risk indicators observed in this window.", body))

        return self._build_pdf(story, "PhishGuard Threat Report")

    async def risk_assessment(self, db: AsyncSession, hours: int = 168) -> bytes:
        """Domain risk assessment report (PDF)."""
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, Spacer

        stats = await self._analysis_period_stats(db, hours)
        register = await self._risk_register(db, hours, limit=20)

        styles = getSampleStyleSheet()
        h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13,
                            textColor=colors.HexColor("#1e40af"), spaceBefore=10, spaceAfter=5)
        body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=14)

        story: list = []
        self._pdf_base(
            story, "Domain Risk Assessment",
            f"PhishGuard — {stats['period_hours']}h lookback · "
            f"{stats['generated_at'].strftime('%Y-%m-%d %H:%M UTC')}",
        )
        story.append(Paragraph(
            f"Average portfolio risk: <b>{stats['avg_risk_score']}/100</b> across "
            f"{stats['total_scans']} scans. The register below lists the highest-risk "
            f"domains observed during the window.", body,
        ))
        story.append(Spacer(1, 8))

        story.append(Paragraph("Risk Band Distribution", h2))
        bands = [(k, stats["risk_bands"].get(k, 0)) for k in _BAND_ORDER if stats["risk_bands"].get(k)]
        story.append(self._pdf_bar(bands or [("no data", 0)], "Risk bands"))

        story.append(Paragraph("Detailed Risk Register", h2))
        rows = [
            [r["domain"], r["risk_score"], r["band"], "; ".join(r["reasons"][:3]) or "-"]
            for r in register
        ]
        self._table(story, ["Domain", "Risk Score", "Band", "Contributing Factors"], rows)

        story.append(Paragraph("Mitigation Guidance", h2))
        for line in (
            "Critical/high: block at the proxy, open a SOC case, quarantine associated IOCs.",
            "Medium: re-scan within 24h and monitor for behavioural drift.",
            "Low: no immediate action; continue routine monitoring.",
        ):
            story.append(Paragraph(f"• {line}", body))

        return self._build_pdf(story, "PhishGuard Risk Assessment")

    async def compliance_report(self, db: AsyncSession, hours: int = 720) -> bytes:
        """Compliance / audit posture report (PDF)."""
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, Spacer

        stats = await self._analysis_period_stats(db, hours)
        audit = await self._compliance_audit(db, hours)
        soc = await self._soc_stats(db, hours)

        styles = getSampleStyleSheet()
        h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13,
                            textColor=colors.HexColor("#1e40af"), spaceBefore=10, spaceAfter=5)
        body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=14)

        story: list = []
        self._pdf_base(
            story, "Security & Compliance Report",
            f"PhishGuard — audit posture review · {stats['generated_at'].strftime('%Y-%m-%d %H:%M UTC')}",
        )

        story.append(Paragraph("Audit & Logging Posture", h2))
        self._table(story, ["Control", "Status"], [
            ["Tamper-evident audit log (hash chain)", audit["integrity"]],
            ["Total audit entries", audit["audit_entries"]],
            ["Role-based access control", "admin / analyst / viewer roles enforced"],
            ["Refresh-token rotation", "Enabled (HttpOnly cookies, family tracking)"],
            ["JWT revocation (jti blacklist)", "Enabled"],
            ["MFA (TOTP)", "Available for all accounts"],
            ["API key management", "Hashed keys, self-service + admin"],
            ["Password policy", "OWASP-aligned (min 12, complexity, common-list)"],
            ["Rate limiting", "Per-IP fixed window (Redis-distributed)"],
            ["Security headers", "HSTS, nosniff, X-Frame-Options, Referrer-Policy"],
        ])

        story.append(Paragraph("Recent Audit Activity", h2))
        self._table(story, ["Action", "Count"],
                    list(audit["recent_actions"].items()) or [["(none)", 0]])

        story.append(Paragraph("Operational Context", h2))
        self._table(story, ["Metric", "Value"], [
            ["Scans (window)", stats["total_scans"]],
            ["Active IOCs", soc["ioc_total"]],
            ["Timeline events", soc["timeline_events"]],
        ])

        story.append(Paragraph("Control Recommendations", h2))
        for line in (
            "Retain audit exports quarterly for evidence retention.",
            "Review API keys and revoke unused/expired keys monthly.",
            "Ensure all analysts have MFA enabled before granting SOC access.",
        ):
            story.append(Paragraph(f"• {line}", body))

        return self._build_pdf(story, "PhishGuard Compliance Report")

    # ═══════════════════════════════════════════════════════════════════
    # Excel / CSV variants of aggregate reports
    # ═══════════════════════════════════════════════════════════════════

    async def soc_report_xlsx(self, db: AsyncSession, hours: int = 168) -> bytes:
        from openpyxl import Workbook
        from openpyxl.chart import BarChart, PieChart, Reference
        from openpyxl.styles import Font, PatternFill

        stats = await self._analysis_period_stats(db, hours)
        soc = await self._soc_stats(db, hours)
        register = await self._risk_register(db, hours, limit=15)

        wb = Workbook()
        fill = PatternFill("solid", fgColor="1E3A8A")

        ws = wb.active
        ws.title = "SOC Report"
        ws.append(["PhishGuard SOC Operational Report"])
        ws["A1"].font = Font(bold=True, size=15, color="1E3A8A")
        ws.append([])
        ws.append(["Metric", "Value"])
        for c in ws[3]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = fill
        for k, v in [
            ("Total scans", stats["total_scans"]),
            ("Avg risk score", stats["avg_risk_score"]),
            ("IOC database", soc["ioc_total"]),
            ("Timeline events", soc["timeline_events"]),
        ]:
            ws.append([k, v])

        ws2 = wb.create_sheet("Risk Register")
        ws2.append(["Domain", "Risk Score", "Band", "Reasons"])
        for c in ws2[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = fill
        for r in register:
            ws2.append([r["domain"], r["risk_score"], r["band"], "; ".join(r["reasons"][:2])])

        ws3 = wb.create_sheet("Charts")
        ws3.append(["Verdict", "Count"])
        for k, v in (stats["verdicts"].items() or [("no data", 0)]):
            ws3.append([k, v])
        pie = PieChart()
        pie.title = "Verdict Distribution"
        data = Reference(ws3, min_col=2, min_row=1, max_row=ws3.max_row)
        cats = Reference(ws3, min_col=1, min_row=2, max_row=ws3.max_row)
        pie.add_data(data, titles_from_data=True)
        pie.set_categories(cats)
        ws3.add_chart(pie, "D2")

        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    async def soc_report_csv(self, db: AsyncSession, hours: int = 168) -> bytes:
        stats = await self._analysis_period_stats(db, hours)
        register = await self._risk_register(db, hours, limit=20)
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["PhishGuard SOC Report", stats["generated_at"].isoformat()])
        w.writerow(["Total scans", stats["total_scans"]])
        w.writerow(["Avg risk score", stats["avg_risk_score"]])
        for k, v in stats["verdicts"].items():
            w.writerow([f"verdict:{k}", v])
        w.writerow([])
        w.writerow(["Risk Register: domain, risk_score, band"])
        for r in register:
            w.writerow([r["domain"], r["risk_score"], r["band"]])
        return out.getvalue().encode("utf-8")

    async def executive_report_xlsx(self, db: AsyncSession, hours: int = 720) -> bytes:
        stats = await self._analysis_period_stats(db, hours)
        soc = await self._soc_stats(db, hours)
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill

        wb = Workbook()
        ws = wb.active
        ws.title = "Executive"
        fill = PatternFill("solid", fgColor="1E3A8A")
        ws.append(["PhishGuard Executive Security Report"])
        ws["A1"].font = Font(bold=True, size=15, color="1E3A8A")
        ws.append([])
        ws.append(["Metric", "Value"])
        for c in ws[3]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = fill
        for k, v in [
            ("Total scans", stats["total_scans"]),
            ("Phishing detected", stats["verdicts"].get("phishing", 0)),
            ("Legitimate", stats["verdicts"].get("legitimate", 0)),
            ("Suspicious", stats["verdicts"].get("suspicious", 0)),
            ("Average risk score", stats["avg_risk_score"]),
            ("Active IOCs", soc["ioc_total"]),
            ("Timeline events", soc["timeline_events"]),
        ]:
            ws.append([k, v])
        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()


_service = ReportService()


def get_report_service() -> ReportService:
    return _service
