"""
PhishGuard – Reports Endpoints
==============================
GET /api/v1/reports/{analysis_id}      – generate PDF forensic report (default)
GET /api/v1/reports/{analysis_id}/pdf  – generate PDF forensic report
GET /api/v1/reports/{analysis_id}/csv  – generate CSV summary report
GET /api/v1/reports/{analysis_id}/json – generate JSON data export
"""

from __future__ import annotations

import io
import uuid
import csv
import json
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status, Response

from app.core.dependencies import AsyncSessionDep, OptionalUserDep
from app.models.analysis import URLAnalysis
from app.models.threat_intel import ThreatIntelligenceReport
from app.models.ml_models import RiskScore
from app.services.analysis_service import _display_model_name, _BAND_LEVELS
from app.schemas.api_schemas import SHAPFeatureItem, map_shap_features
from sqlalchemy import select
from sqlalchemy.orm import selectinload

router = APIRouter()

def get_band_label(band: str | None) -> str:
    if not band:
        return "Unknown"
    return band.replace("_", " ").title()

async def _get_analysis_or_404(analysis_id: uuid.UUID, db: AsyncSessionDep) -> URLAnalysis:
    from app.models.ml_models import Prediction, ModelVersion, SHAPExplanation, SHAPFeatureImportance
    result = await db.execute(
        select(URLAnalysis)
        .options(
            selectinload(URLAnalysis.user),
            selectinload(URLAnalysis.risk_score),
            selectinload(URLAnalysis.threat_intel).selectinload(ThreatIntelligenceReport.virustotal),
            selectinload(URLAnalysis.threat_intel).selectinload(ThreatIntelligenceReport.safe_browsing),
            selectinload(URLAnalysis.threat_intel).selectinload(ThreatIntelligenceReport.abuseipdb),
            selectinload(URLAnalysis.threat_intel).selectinload(ThreatIntelligenceReport.whois),
            selectinload(URLAnalysis.threat_intel).selectinload(ThreatIntelligenceReport.ssl),
            selectinload(URLAnalysis.predictions).selectinload(Prediction.model_version).selectinload(ModelVersion.model),
            selectinload(URLAnalysis.shap_explanations).selectinload(SHAPExplanation.feature_importances),
        )
        .where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis {analysis_id} not found",
        )
    return analysis

# ═══════════════════════════════════════════════════════════════════════
# Phase 2 – Enterprise aggregate reports
# (registered before /{analysis_id} so fixed paths never match the UUID route)
# ═══════════════════════════════════════════════════════════════════════

from app.services.report_service import get_report_service

_report_service = get_report_service()


@router.get(
    "/soc",
    summary="SOC operational report (PDF / Excel / CSV)",
    description="Cases, alerts, IOCs, risk register and charts over a lookback window.",
)
async def get_soc_report(
    db: AsyncSessionDep,
    period_hours: int = Query(168, ge=1, le=24 * 365),
    format: str = Query("pdf", pattern="^(pdf|xlsx|csv)$"),
) -> Response:
    if format == "xlsx":
        content = await _report_service.soc_report_xlsx(db, period_hours)
        media, ext = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"
    elif format == "csv":
        content = await _report_service.soc_report_csv(db, period_hours)
        media, ext = "text/csv", "csv"
    else:
        content = await _report_service.soc_report(db, period_hours)
        media, ext = "application/pdf", "pdf"
    return Response(
        content=content, media_type=media,
        headers={"Content-Disposition": f"attachment; filename=phishguard_soc_report.{ext}"},
    )


@router.get(
    "/executive",
    summary="Executive security report (PDF / Excel)",
    description="Board-level KPI summary with charts over a lookback window.",
)
async def get_executive_report(
    db: AsyncSessionDep,
    period_hours: int = Query(720, ge=1, le=24 * 365),
    format: str = Query("pdf", pattern="^(pdf|xlsx)$"),
) -> Response:
    if format == "xlsx":
        content = await _report_service.executive_report_xlsx(db, period_hours)
        media, ext = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"
    else:
        content = await _report_service.executive_report(db, period_hours)
        media, ext = "application/pdf", "pdf"
    return Response(
        content=content, media_type=media,
        headers={"Content-Disposition": f"attachment; filename=phishguard_executive_report.{ext}"},
    )


@router.get(
    "/threat",
    summary="Weekly / monthly threat report (PDF)",
)
async def get_threat_report(
    db: AsyncSessionDep,
    granularity: str = Query("weekly", pattern="^(weekly|monthly)$"),
) -> Response:
    content = await _report_service.threat_report(db, granularity)
    return Response(
        content=content, media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=phishguard_threat_report.pdf"},
    )


@router.get(
    "/risk-assessment",
    summary="Domain risk assessment report (PDF)",
)
async def get_risk_assessment_report(
    db: AsyncSessionDep,
    period_hours: int = Query(168, ge=1, le=24 * 365),
) -> Response:
    content = await _report_service.risk_assessment(db, period_hours)
    return Response(
        content=content, media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=phishguard_risk_assessment.pdf"},
    )


@router.get(
    "/compliance",
    summary="Security & compliance report (PDF)",
    description="Audit posture, RBAC, MFA, and security-controls review.",
)
async def get_compliance_report(
    db: AsyncSessionDep,
    period_hours: int = Query(720, ge=1, le=24 * 365),
) -> Response:
    content = await _report_service.compliance_report(db, period_hours)
    return Response(
        content=content, media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=phishguard_compliance_report.pdf"},
    )


@router.get(
    "/{analysis_id}",
    summary="Generate PDF forensic report (default format)",
    include_in_schema=True,
)
async def get_default_report(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> Response:
    """Alias of the PDF report endpoint (no format suffix)."""
    return await get_pdf_report(analysis_id, db, current_user)


@router.get("/{analysis_id}/pdf")
async def get_pdf_report(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> Response:
    analysis = await _get_analysis_or_404(analysis_id, db)

    # Auth check: only owners or admins can download reports of linked scans
    if analysis.user_id and current_user:
        if analysis.user_id != current_user.id and not current_user.has_role("admin"):
            raise HTTPException(status_code=403, detail="Access denied")

    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()
    story = []

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=22,
        textColor=colors.HexColor('#1e3a8a'),
        spaceAfter=15
    )
    section_title_style = ParagraphStyle(
        'SectionTitle',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        textColor=colors.HexColor('#1e40af'),
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True
    )
    body_style = ParagraphStyle(
        'BodyTextCustom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        textColor=colors.HexColor('#334155'),
        leading=14
    )
    bold_body_style = ParagraphStyle(
        'BoldBodyTextCustom',
        parent=body_style,
        fontName='Helvetica-Bold'
    )

    # Document Header Banner
    story.append(Paragraph("PhishGuard Security Analysis Report", title_style))
    story.append(Paragraph(f"Generated on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}", body_style))
    story.append(Spacer(1, 15))

    # Meta Grid
    user_email = analysis.user.email if analysis.user else "Anonymous User"
    meta_data = [
        [Paragraph("Target URL:", bold_body_style), Paragraph(analysis.url, body_style)],
        [Paragraph("Scan Verdict:", bold_body_style), Paragraph(str(analysis.final_verdict or "unknown").upper(), bold_body_style)],
        [Paragraph("Ensemble Confidence:", bold_body_style), Paragraph(f"{round((analysis.confidence_score or 0) * 100, 1)}%", body_style)],
        [Paragraph("Risk Score / Meter:", bold_body_style), Paragraph(f"{analysis.risk_score.score if analysis.risk_score else 'N/A'} / 100 ({get_band_label(analysis.risk_score.band) if analysis.risk_score else 'Unknown'})", body_style)],
        [Paragraph("Security Auditor:", bold_body_style), Paragraph(user_email, body_style)],
        [Paragraph("Analysis ID Reference:", bold_body_style), Paragraph(str(analysis.id), body_style)],
    ]
    t_meta = Table(meta_data, colWidths=[130, 390])
    t_meta.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('BACKGROUND', (0,0), (0,-1), colors.HexColor('#f8fafc')),
        ('PADDING', (0,0), (-1,-1), 6),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 15))

    # Risk Factors
    story.append(Paragraph("Risk Factors", section_title_style))
    if analysis.risk_score and analysis.risk_score.reasons:
        for reason in analysis.risk_score.reasons:
            story.append(Paragraph(f"• {reason}", body_style))
    else:
        story.append(Paragraph("No specific risk factors recorded for this scan.", body_style))
    story.append(Spacer(1, 15))

    # Threat Intelligence Grid
    story.append(Paragraph("Threat Intelligence Feed Matches", section_title_style))
    ti = analysis.threat_intel
    
    ti_data = [
        [Paragraph("Indicator / Vendor", bold_body_style), Paragraph("Result Status / Detections", bold_body_style)],
        [Paragraph("Overall Threat Verdict", bold_body_style), Paragraph(str(ti.overall_verdict).upper() if ti else "UNKNOWN", body_style)],
        [Paragraph("VirusTotal API Engine", body_style), Paragraph(f"{ti.virustotal.malicious_count} malicious detections" if ti and ti.virustotal else "Not Listed / Unavailable", body_style)],
        [Paragraph("Google Safe Browsing", body_style), Paragraph("DANGER (Unsafe match)" if ti and ti.safe_browsing and ti.safe_browsing.is_unsafe else "Safe / Clean", body_style)],
        [Paragraph("AbuseIPDB Confidence", body_style), Paragraph(f"{ti.abuseipdb.abuse_confidence_score}% abuse score" if ti and ti.abuseipdb else "Clean / No reports", body_style)],
        [Paragraph("PhishTank Feed", body_style), Paragraph("Listed (Verified Threat)" if ti and getattr(ti, "phishtank_match", False) else "Not Listed", body_style)],
        [Paragraph("OpenPhish Feed", body_style), Paragraph("Listed (Verified Threat)" if ti and getattr(ti, "openphish_match", False) else "Not Listed", body_style)],
    ]
    t_ti = Table(ti_data, colWidths=[180, 340])
    t_ti.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
        ('PADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(t_ti)
    story.append(Spacer(1, 15))

    # Security Headers and SSL analysis
    story.append(Paragraph("SSL & Registrar Details", section_title_style))
    ssl_issuer = ti.ssl.issuer if ti and ti.ssl else "N/A"
    domain_age = f"{ti.whois.domain_age_days} days" if ti and ti.whois and ti.whois.domain_age_days else "Unknown"
    ssl_valid = "VALID" if ti and ti.ssl and ti.ssl.is_valid else "INVALID / EXPIRED"

    ssl_data = [
        [Paragraph("SSL Certification status", bold_body_style), Paragraph(ssl_valid, body_style)],
        [Paragraph("SSL Certificate Issuer", bold_body_style), Paragraph(ssl_issuer, body_style)],
        [Paragraph("Domain Lifecycle Age", bold_body_style), Paragraph(domain_age, body_style)],
    ]
    t_ssl = Table(ssl_data, colWidths=[180, 340])
    t_ssl.setStyle(TableStyle([
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('PADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(t_ssl)
    story.append(Spacer(1, 15))

    # ML Prediction Breakdown
    story.append(Paragraph("Machine Learning Prediction Breakdown", section_title_style))
    if analysis.predictions:
        ml_data = [
            [Paragraph("Model", bold_body_style), Paragraph("Verdict", bold_body_style), Paragraph("Confidence", bold_body_style)],
        ]
        for p in analysis.predictions:
            model_disp = _display_model_name(
                p.model_version.model.name if p.model_version and p.model_version.model else "ensemble"
            )
            conf_pct = f"{round((p.confidence or 0) * 100, 1)}%" if (p.confidence or 0) <= 1 else f"{round(p.confidence or 0, 1)}%"
            ml_data.append([
                Paragraph(str(model_disp), body_style),
                Paragraph(str(p.verdict).upper(), body_style),
                Paragraph(conf_pct, body_style),
            ])
        t_ml = Table(ml_data, colWidths=[180, 140, 200])
        t_ml.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
            ('PADDING', (0,0), (-1,-1), 5),
        ]))
        story.append(t_ml)
    else:
        story.append(Paragraph("No per-model predictions recorded for this scan.", body_style))
    story.append(Spacer(1, 15))

    # SHAP Feature Explanations
    story.append(Paragraph("SHAP Feature Explanations", section_title_style))
    local_exp = next(
        (exp for exp in analysis.shap_explanations if exp.explanation_type == "local"),
        None,
    )
    if local_exp and local_exp.feature_importances:
        shap_data = [
            [Paragraph("Feature", bold_body_style), Paragraph("Impact", bold_body_style), Paragraph("Direction", bold_body_style)],
        ]
        for fi in sorted(local_exp.feature_importances, key=lambda f: f.rank)[:15]:
            # Keep the same sign convention as the API (map_shap_features):
            # impact = -shap_value; a positive SHAP contribution drives the
            # verdict toward RISK, negative toward SAFE.
            impact = round(-float(fi.shap_value), 4)
            direction = "Risk" if fi.shap_value >= 0 else "Safe"
            shap_data.append([
                Paragraph(fi.feature_name, body_style),
                Paragraph(f"{impact:+}", body_style),
                Paragraph(direction, body_style),
            ])
        t_shap = Table(shap_data, colWidths=[220, 120, 180])
        t_shap.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
            ('PADDING', (0,0), (-1,-1), 5),
        ]))
        story.append(t_shap)
    else:
        story.append(Paragraph("No SHAP explanation recorded for this scan.", body_style))
    story.append(Spacer(1, 15))

    # Recommendations
    story.append(Paragraph("Platform Auditor Recommendations", section_title_style))
    if analysis.final_verdict == "phishing":
        rec_text = "<b>CRITICAL CAUTION</b>: This website has been flagged as PHISHING by PhishGuard's ensemble learning engine. Do NOT input login credentials, banking details, or download any attachments. Recommended action: Close browser tab immediately and report to local IT administrators."
    elif analysis.final_verdict == "suspicious":
        rec_text = "<b>PROCEED WITH CAUTION</b>: This website has suspicious signals (e.g. recent domain registration, missing safety headers, or marginal community reports). Treat input forms with high scrutiny and verify the domain address matches the official company brand exactly."
    else:
        rec_text = "<b>LEGITIMATE</b>: No significant malicious telemetry was detected for this URL. Standard safety protocols apply. Confirm HTTPS indicator remains green."
    
    story.append(Paragraph(rec_text, body_style))

    # Build document
    doc.build(story)
    pdf_content = buffer.getvalue()
    buffer.close()

    filename = f"phishguard_report_{analysis_id}.pdf"
    return Response(
        content=pdf_content,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

@router.get("/{analysis_id}/csv")
async def get_csv_report(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> Response:
    analysis = await _get_analysis_or_404(analysis_id, db)

    # Auth check
    if analysis.user_id and current_user:
        if analysis.user_id != current_user.id and not current_user.has_role("admin"):
            raise HTTPException(status_code=403, detail="Access denied")

    output = io.StringIO()
    writer = csv.writer(output)

    # Write Headers & Row Data
    writer.writerow(["Field", "Value"])
    writer.writerow(["Analysis ID", str(analysis.id)])
    writer.writerow(["Target URL", analysis.url])
    writer.writerow(["Final Verdict", analysis.final_verdict])
    writer.writerow(["Ensemble Confidence Score", f"{round((analysis.confidence_score or 0) * 100, 1)}%"])
    writer.writerow(["Risk Score", analysis.risk_score.score if analysis.risk_score else "N/A"])
    writer.writerow(["Risk Band", get_band_label(analysis.risk_score.band) if analysis.risk_score else "N/A"])
    writer.writerow(["Scan Timestamp", analysis.submitted_at.isoformat()])
    
    if analysis.threat_intel:
        ti = analysis.threat_intel
        writer.writerow(["Threat Verdict", ti.overall_verdict])
        writer.writerow(["Threat Count", ti.threat_count])
        writer.writerow(["VirusTotal Detections", ti.virustotal.malicious_count if ti.virustotal else "N/A"])
        writer.writerow(["Google Safe Browsing Unsafe", ti.safe_browsing.is_unsafe if ti.safe_browsing else "N/A"])
        writer.writerow(["AbuseIPDB Confidence Score", ti.abuseipdb.abuse_confidence_score if ti.abuseipdb else "N/A"])
    
    csv_content = output.getvalue()
    output.close()
    
    filename = f"phishguard_report_{analysis_id}.csv"
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

@router.get("/{analysis_id}/json")
async def get_json_report(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> Response:
    analysis = await _get_analysis_or_404(analysis_id, db)

    # Auth check
    if analysis.user_id and current_user:
        if analysis.user_id != current_user.id and not current_user.has_role("admin"):
            raise HTTPException(status_code=403, detail="Access denied")

    # Normalise confidence to the same 0-100 scale used by /analysis and the
    # PDF report (Task 8: consistent scales across every endpoint).
    conf = analysis.confidence_score
    conf_pct = round((conf or 0) * 100, 2) if (conf or 0) <= 1 else round(conf or 0, 2)

    # Per-model predictions — same display names + confidence scale as /analysis
    model_predictions = []
    for p in analysis.predictions or []:
        if not (p.model_version and p.model_version.model):
            continue
        raw_c = p.confidence or 0.0
        model_predictions.append({
            "model_name": _display_model_name(p.model_version.model.name),
            "model_version": p.model_version.version,
            "verdict": p.verdict,
            "confidence": round(raw_c * 100, 2) if raw_c <= 1 else round(raw_c, 2),
            "inference_time_ms": p.inference_time_ms,
        })

    # SHAP top features — same shape as GET /shap/{analysis_id}
    shap_features = []
    local_exp = next(
        (exp for exp in analysis.shap_explanations if exp.explanation_type == "local"),
        None,
    )
    if local_exp and local_exp.feature_importances:
        items = [
            SHAPFeatureItem(
                feature_name=fi.feature_name,
                shap_value=fi.shap_value,
                abs_shap_value=fi.abs_shap_value,
                feature_value=fi.feature_value,
                rank=fi.rank,
            )
            for fi in sorted(local_exp.feature_importances, key=lambda f: f.rank)[:15]
        ]
        # map_shap_features returns Pydantic SHAPFeatureNewItem models; the
        # raw json.dumps(default=str) below would stringify them, so convert
        # to plain dicts (same keys the /shap endpoint exposes in JSON).
        for item in map_shap_features(items):
            if hasattr(item, "model_dump"):
                shap_features.append(item.model_dump())
            elif hasattr(item, "dict"):
                shap_features.append(item.dict())
            else:
                shap_features.append(item)

    # Serialize complete data structure
    report_dict = {
        "analysis_id": str(analysis.id),
        "url": analysis.url,
        "final_verdict": analysis.final_verdict,
        "confidence_score": conf_pct,
        "processing_time_ms": analysis.processing_time_ms,
        "submitted_at": analysis.submitted_at.isoformat(),
        "is_cached": analysis.is_cached,
        "risk_score": {
            "score": analysis.risk_score.score,
            "band": analysis.risk_score.band,
            "band_label": get_band_label(analysis.risk_score.band),
            "level": _BAND_LEVELS.get(analysis.risk_score.band, "MEDIUM"),
            "reasons": analysis.risk_score.reasons
        } if analysis.risk_score else None,
        "model_predictions": model_predictions,
        "shap_features": shap_features,
        "threat_intel": {
            "overall_verdict": analysis.threat_intel.overall_verdict,
            "threat_count": analysis.threat_intel.threat_count,
            "virustotal": {
                "malicious_count": analysis.threat_intel.virustotal.malicious_count,
                "suspicious_count": analysis.threat_intel.virustotal.suspicious_count,
                "harmless_count": analysis.threat_intel.virustotal.harmless_count,
            } if analysis.threat_intel.virustotal else None,
            "safe_browsing": {
                "is_unsafe": analysis.threat_intel.safe_browsing.is_unsafe,
                "threat_type": analysis.threat_intel.safe_browsing.threat_type,
            } if analysis.threat_intel.safe_browsing else None,
        } if analysis.threat_intel else None
    }

    json_str = json.dumps(report_dict, indent=2, default=str)
    filename = f"phishguard_report_{analysis_id}.json"
    return Response(
        content=json_str,
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@router.get(
    "/{analysis_id}/xlsx",
    summary="Generate Excel workbook for an analysis",
    description="Multi-sheet workbook: summary, per-model predictions, threat intelligence, charts.",
)
async def get_xlsx_report(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> Response:
    analysis = await _get_analysis_or_404(analysis_id, db)

    if analysis.user_id and current_user:
        if analysis.user_id != current_user.id and not current_user.has_role("admin"):
            raise HTTPException(status_code=403, detail="Access denied")

    content = await _report_service.analysis_xlsx(db, analysis)
    filename = f"phishguard_report_{analysis_id}.xlsx"
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
