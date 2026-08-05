"""
PhishGuard – AI Services (Phase 2)
=====================================
Endpoints:
  POST /api/v1/ai/security-assistant  – explain why a website is risky
  POST /api/v1/ai/website-advisor     – trust recommendation for a website

Both services answer from REAL data only:
  - URL analysis records (URLAnalysis)
  - ML predictions / risk score (RiskScore)
  - SHAP local explanations (SHAPExplanation + feature importances)
  - threat intelligence (ThreatIntelligenceReport & vendor results)
  - risk factors (risk_breakdown / warnings from the analysis response)
"""

from __future__ import annotations

import re
import uuid
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.analysis import URLAnalysis
from app.models.ml_models import RiskScore, SHAPExplanation
from app.models.threat_intel import (
    AbuseIPDBResult, SafeBrowsingResult, ThreatIntelligenceReport, VirusTotalResult,
)
from app.schemas.soc_schemas import (
    SecurityAssistantResponse,
    WebsiteAdvisorResponse,
)

_BAND_LEVEL: dict[str, str] = {
    "high_risk": "CRITICAL",
    "medium_risk": "HIGH",
    "low_risk": "MEDIUM",
    "safe": "LOW",
}

# Feature-name -> human readable label used when explaining SHAP reasons
_FEATURE_LABELS: dict[str, str] = {
    "domain_age_days": "low domain age",
    "is_recently_registered": "recent domain registration",
    "has_whois": "missing WHOIS record",
    "ssl_is_valid": "invalid SSL certificate",
    "ssl_is_self_signed": "self-signed certificate",
    "has_https": "no HTTPS",
    "url_length": "suspiciously long URL",
    "url_entropy": "high URL entropy",
    "dot_count": "excessive dots in hostname",
    "hyphen_count": "excessive hyphens in hostname",
    "at_symbol_count": "@ symbol in URL",
    "has_ip_address": "raw IP address in URL",
    "subdomain_count": "excessive subdomains",
    "has_login_form": "password capture form",
    "password_field_count": "multiple password fields",
    "hidden_input_count": "hidden form inputs",
    "has_meta_refresh": "meta refresh redirect",
    "has_suspicious_redirect": "suspicious redirects",
    "has_suspicious_keywords": "suspicious keywords in page",
    "vt_malicious_count": "VirusTotal malicious detections",
    "gsb_is_unsafe": "Google Safe Browsing blocklist match",
    "abuseipdb_confidence_score": "AbuseIPDB reputation score",
    "abuseipdb_is_tor": "Tor exit node",
    "name_server_count": "abnormal name server count",
}

# Simple heuristic category detection for risk reasons
_KEYWORD_HINTS: list[tuple[list[str], str]] = [
    (["phish", "login", "credential", "password", "web form"], "phishing"),
    (["malware", "trojan", "ransomware", "exploit", "download"], "malware"),
    (["fraud", "scam", "counterfeit", "refund"], "fraud"),
    (["spam", "bulk", "unwanted"], "spam"),
]


def _hostname(url: str) -> str:
    try:
        return (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
    except Exception:
        return ""


def _extract_domain(message: str) -> str | None:
    """Pull a bare domain out of a natural-language message."""
    m = re.search(r"(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:\s]|$)", message, re.IGNORECASE)
    return m.group(1).lower() if m else None


class AIService:
    """Rule-driven AI answers grounded in real analysis data."""

    # ──────────────────────────────────────────────────────────────────────
    # AI SECURITY ASSISTANT
    # ──────────────────────────────────────────────────────────────────────

    async def security_assistant(
        self,
        db: AsyncSession,
        message: str,
        analysis_id: str | None = None,
    ) -> SecurityAssistantResponse:
        analysis = await self._resolve_analysis(db, message, analysis_id)

        if analysis is None:
            return SecurityAssistantResponse(
                answer=(
                    "I couldn't find an analysis for that domain yet. "
                    "Run a scan first (e.g. 'Scan https://example.com'), then ask me again "
                    "and I can explain exactly why it is — or isn't — risky."
                ),
                risk_summary="No analysis found",
                recommendations=["Run a URL scan from the Analyze page, then return here."],
            )

        data = await self._collect_analysis(db, analysis)

        # ── Build the risk narrative ────────────────────────────────────
        verdict = analysis.final_verdict or "unknown"
        confidence = round((analysis.confidence_score or 0) * 100, 1)
        rs = data["risk_score"]
        score = rs.score if rs else 50
        level = _BAND_LEVEL.get(rs.band if rs else "", "MEDIUM") if rs else "MEDIUM"

        # Explain with SHAP when available
        shap_notes: list[str] = []
        for feat in data["shap_features"]:
            name = feat["feature_name"]
            label = _FEATURE_LABELS.get(name, name.replace("_", " "))
            direction = "raises" if feat["shap_value"] > 0 else "lowers"
            shap_notes.append(f"{label} {direction} risk")

        # Threat-intel narrative
        ti_notes: list[str] = []
        ti = data["threat_intel"]
        if ti:
            vt = ti.get("virustotal")
            if vt and (vt.get("malicious_count") or 0) > 0:
                ti_notes.append(
                    f"{vt['malicious_count']} VirusTotal engines flag this as malicious"
                )
            gsb = ti.get("safe_browsing")
            if gsb and gsb.get("is_unsafe"):
                ti_notes.append(f"Google Safe Browsing reports: {gsb.get('threat_type')}")
            abuse = ti.get("abuseipdb")
            if abuse and (abuse.get("abuse_confidence_score") or 0) >= 50:
                ti_notes.append(
                    f"AbuseIPDB confidence {abuse['abuse_confidence_score']}% ({abuse.get('total_reports', 0)} reports)"
                )

        reasons = (rs.reasons if rs else []) or []
        answer_parts = [
            f"**{data['host']}** scores **{score}/100 ({level})** with the ML verdict **{verdict}** "
            f"at {confidence}% confidence."
        ]
        if shap_notes:
            answer_parts.append("\nKey contributing factors:\n- " + "\n- ".join(shap_notes[:5]))
        if ti_notes:
            answer_parts.append("\nThreat intelligence:\n- " + "\n- ".join(ti_notes[:3]))
        if reasons:
            answer_parts.append("\nEngine risk reasons:\n- " + "\n- ".join(reasons[:5]))
        if not shap_notes and not ti_notes and not reasons:
            answer_parts.append("\nNo significant risk factors were detected in this analysis.")

        risk_summary = (
            f"Verdict: {verdict} | Risk: {score}/100 ({level}) | "
            f"Confidence: {confidence}% | {len(ti_notes)} intel signals"
        )
        recommendations = self._build_recommendations(verdict, score, level, reasons, data)

        return SecurityAssistantResponse(
            answer="\n".join(answer_parts),
            risk_summary=risk_summary,
            recommendations=recommendations,
        )

    # ──────────────────────────────────────────────────────────────────────
    # AI WEBSITE ADVISOR
    # ──────────────────────────────────────────────────────────────────────

    async def website_advisor(
        self,
        db: AsyncSession,
        message: str,
        analysis_id: str | None = None,
    ) -> WebsiteAdvisorResponse:
        analysis = await self._resolve_analysis(db, message, analysis_id)

        if analysis is None:
            return WebsiteAdvisorResponse(
                message=(
                    "I can give you a trust recommendation once this website has been analyzed. "
                    "Run a scan first, then ask 'Can I trust this website?' again."
                ),
                confidence=0.0,
                recommendation="Not analyzed yet — run a scan first.",
            )

        data = await self._collect_analysis(db, analysis)
        verdict = analysis.final_verdict or "unknown"
        rs = data["risk_score"]
        score = rs.score if rs else 50
        confidence = round(min(max(score / 100.0, 0.0), 1.0), 2)
        level = _BAND_LEVEL.get(rs.band if rs else "", "MEDIUM") if rs else "MEDIUM"

        if verdict == "legitimate" and score < 40:
            rec = "Safe to use — proceed normally"
            note = "The ML ensemble and risk engine found no significant threat indicators."
        elif verdict == "suspicious" or 40 <= score <= 69:
            rec = "Proceed with caution"
            note = "Some risk indicators were found; avoid entering sensitive credentials or payments."
        elif verdict == "phishing" or score >= 70:
            rec = "Avoid — high risk of phishing"
            note = "Strong malicious signals detected. Do not enter credentials or financial details."
        else:
            rec = "Review carefully"
            note = "Insufficient evidence either way — treat as unverified."

        # Optionally contextualize the answer with the user's question
        advice = (
            f"For **{data['host']}**: risk score {score}/100 ({level}), ML verdict '{verdict}' "
            f"with {round((analysis.confidence_score or 0) * 100, 1)}% confidence. {note}"
        )
        if any(k in message.lower() for k in ["trust", "safe", "buy", "legit", "fake"]):
            advice += (
                " The recommendation is based on the URL structure, WHOIS age, SSL validity, "
                "machine-learning ensemble, and live threat-intelligence feeds."
            )

        return WebsiteAdvisorResponse(
            message=advice,
            confidence=confidence,
            recommendation=rec,
        )

    # ──────────────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────────────

    async def _resolve_analysis(
        self,
        db: AsyncSession,
        message: str,
        analysis_id: str | None,
    ) -> URLAnalysis | None:
        # 1. Explicit analysis id
        if analysis_id:
            try:
                aid = uuid.UUID(analysis_id)
                an = (await db.execute(select(URLAnalysis).where(URLAnalysis.id == aid))).scalar_one_or_none()
                if an:
                    return an
            except (ValueError, TypeError):
                pass

        # 2. Domain mentioned in the message
        domain = _extract_domain(message)
        if domain:
            an = (await db.execute(
                select(URLAnalysis)
                .where(URLAnalysis.url.ilike(f"%{domain}%"), URLAnalysis.status == "completed")
                .order_by(URLAnalysis.submitted_at.desc())
                .limit(1)
            )).scalar_one_or_none()
            if an:
                return an

        # 3. Latest completed analysis as fallback context
        return (await db.execute(
            select(URLAnalysis)
            .where(URLAnalysis.status == "completed")
            .order_by(URLAnalysis.submitted_at.desc())
            .limit(1)
        )).scalar_one_or_none()

    async def _collect_analysis(self, db: AsyncSession, analysis: URLAnalysis) -> dict[str, Any]:
        """Gather risk score, threat intel, and SHAP data for one analysis."""
        rs = (await db.execute(select(RiskScore).where(RiskScore.analysis_id == analysis.id))).scalar_one_or_none()

        ti: dict[str, Any] | None = None
        ti_row = (await db.execute(
            select(ThreatIntelligenceReport).where(ThreatIntelligenceReport.analysis_id == analysis.id)
        )).scalar_one_or_none()
        if ti_row:
            vt = (await db.execute(
                select(VirusTotalResult).where(VirusTotalResult.report_id == ti_row.id)
            )).scalar_one_or_none()
            gsb = (await db.execute(
                select(SafeBrowsingResult).where(SafeBrowsingResult.report_id == ti_row.id)
            )).scalar_one_or_none()
            abuse = (await db.execute(
                select(AbuseIPDBResult).where(AbuseIPDBResult.report_id == ti_row.id)
            )).scalar_one_or_none()
            ti = {
                "overall_verdict": ti_row.overall_verdict,
                "threat_count": ti_row.threat_count,
                "virustotal": {
                    "malicious_count": vt.malicious_count if vt else 0,
                    "suspicious_count": vt.suspicious_count if vt else 0,
                } if vt else None,
                "safe_browsing": {"is_unsafe": gsb.is_unsafe, "threat_type": gsb.threat_type} if gsb else None,
                "abuseipdb": {
                    "abuse_confidence_score": abuse.abuse_confidence_score if abuse else 0,
                    "total_reports": abuse.total_reports if abuse else 0,
                    "country_code": abuse.country_code if abuse else None,
                } if abuse else None,
            }

        # SHAP local explanation
        shap_features: list[dict[str, Any]] = []
        shap_row = (await db.execute(
            select(SHAPExplanation)
            .options(selectinload(SHAPExplanation.feature_importances))
            .where(
                SHAPExplanation.analysis_id == analysis.id,
                SHAPExplanation.explanation_type == "local",
            )
        )).scalars().first()
        if shap_row:
            for fi in sorted(shap_row.feature_importances, key=lambda f: f.rank):
                shap_features.append({
                    "feature_name": fi.feature_name,
                    "shap_value": fi.shap_value,
                    "abs_shap_value": fi.abs_shap_value,
                })

        return {
            "host": _hostname(analysis.url) or analysis.url,
            "risk_score": rs,
            "threat_intel": ti,
            "shap_features": shap_features,
        }

    @staticmethod
    def _build_recommendations(
        verdict: str,
        score: int,
        level: str,
        reasons: list[str],
        data: dict[str, Any],
    ) -> list[str]:
        recs: list[str] = []
        if verdict == "phishing" or score >= 70:
            recs.append("Do not visit or submit any credentials — this site is flagged malicious.")
            recs.append("Block the domain at the firewall / DNS level and alert the SOC team.")
            recs.append("Check the SHAP breakdown and threat-intel report for full attribution.")
        elif verdict == "suspicious" or score >= 40:
            recs.append("Treat as untrusted: avoid logins, payments, and file downloads.")
            recs.append("Verify the domain against a secondary reputation source before use.")
        else:
            recs.append("No blocking action required — the site looks legitimate.")
        # Category-specific hints from risk reasons
        for keyword_list, label in _KEYWORD_HINTS:
            if any(k in r.lower() for r in reasons for k in keyword_list):
                recs.append(f"Additional {label} indicators were flagged in the risk breakdown.")
                break
        return list(dict.fromkeys(recs))[:5]
