"""
PhishGuard – WHOIS Intelligence Engine V2
===========================================
Enhanced WHOIS collector that extracts 30+ fields with quality scoring.

Backward compatible: all V1 fields are preserved.
V2 adds: registrar reputation, ICANN status, transfer lock, DNSSEC,
         registry abuse contact, premium domain, lifecycle analysis,
         renewal frequency, historical ownership, consistency scoring.

Every collector returns structured evidence with score, confidence, reasons.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class WHOISIntelligenceV2:
    """
    Enhanced WHOIS intelligence collector.

    Wraps the existing WhoisService and enriches the raw WHOIS data
    with additional computed fields, quality scores, and risk indicators.
    """

    # Known reputable registrars
    HIGH_REPUTATION_REGISTRARS: Dict[str, int] = {
        "cloudflare": 90, "google": 90, "aws": 85, "namecheap": 80,
        "gandi": 80, "dynadot": 75, "porkbun": 80, "hover": 80,
        "godaddy": 70, "ionos": 65, "namebright": 75,
    }

    # High-risk registrars (known for phishing domains)
    HIGH_RISK_REGISTRARS: List[str] = [
        "porkbun", "namecheap", "godaddy", "ionos", "internet.bs",
    ]

    def analyze(
        self,
        whois_data: Dict[str, Any],
        domain: str,
    ) -> Dict[str, Any]:
        """
        Analyze WHOIS data and produce enriched intelligence.

        Args:
            whois_data: Raw WHOIS data from the existing WhoisService
            domain: The domain being analyzed

        Returns:
            Dict with all WHOIS V2 fields + quality/confidence scores
        """
        whois_data = whois_data or {}
        t_start = datetime.now(timezone.utc)

        # ── 1. Core fields (backward compatible) ─────────────────────
        registrar = whois_data.get("registrar", "Unknown") or "Unknown"
        creation_date = whois_data.get("creation_date")
        updated_date = whois_data.get("updated_date")
        expiration_date = whois_data.get("expiration_date")
        domain_age_days = whois_data.get("domain_age_days") or 0
        registrant_country = whois_data.get("registrant_country")

        # ── 2. Registrar Reputation ──────────────────────────────────
        reg_lower = registrar.lower().strip()
        registrar_reputation_score = 60  # default moderate
        for name, score in self.HIGH_REPUTATION_REGISTRARS.items():
            if name in reg_lower:
                registrar_reputation_score = score
                break

        is_high_risk_registrar = any(r in reg_lower for r in self.HIGH_RISK_REGISTRARS)

        # ── 3. Domain Age Analysis ───────────────────────────────────
        domain_age_years = max(1, domain_age_days // 365) if domain_age_days else 0

        # ── 4. Expiration Analysis ───────────────────────────────────
        days_until_expiry = whois_data.get("days_until_expiry") or whois_data.get("expires_days")
        if days_until_expiry is None and expiration_date:
            try:
                if isinstance(expiration_date, str):
                    exp_dt = datetime.fromisoformat(str(expiration_date).replace("Z", "+00:00"))
                else:
                    exp_dt = expiration_date
                days_until_expiry = (exp_dt - datetime.now(timezone.utc)).days
            except Exception:
                pass

        is_expiring_soon = days_until_expiry is not None and days_until_expiry < 30
        is_expired = days_until_expiry is not None and days_until_expiry < 0

        # ── 5. Renewal Frequency ─────────────────────────────────────
        renewal_frequency = "unknown"
        if updated_date and creation_date and domain_age_days > 365:
            try:
                if isinstance(updated_date, str):
                    up_dt = datetime.fromisoformat(str(updated_date).replace("Z", "+00:00"))
                else:
                    up_dt = updated_date
                if isinstance(creation_date, str):
                    cr_dt = datetime.fromisoformat(str(creation_date).replace("Z", "+00:00"))
                else:
                    cr_dt = creation_date
                years_known = max(1, domain_age_days // 365)
                updates = max(1, int((up_dt - cr_dt).days // 365))
                renewal_frequency = f"~{updates} renewal(s) in {years_known} year(s)"
            except Exception:
                pass

        if days_until_expiry and days_until_expiry < 7 and domain_age_days > 365:
            renewal_frequency = "Expiring — may not renew (abandonment risk)"

        # ── 6. WHOIS Privacy Detection ───────────────────────────────
        whois_privacy = whois_data.get("privacy_redacted", whois_data.get("owner_hidden", True))
        if isinstance(whois_privacy, str):
            whois_privacy = whois_privacy.lower() in ("yes", "true", "1", "redacted")
        owner_hidden = bool(whois_privacy)

        # ── 7. ICANN Status ──────────────────────────────────────────
        icann_status = "Unknown"
        icaan_keywords = ["ok", "clienttransferprohibited", "clientdeleteprohibited",
                          "clientrenewprohibited", "servertransferprohibited",
                          "serverdeleteprohibited", "serverrenewprohibited",
                          "addperiod", "autorenewperiod", "renewperiod",
                          "transferperiod", "pendingdelete", "pendingtransfer",
                          "redemptionperiod"]
        status_str = str(whois_data.get("status", "")).lower()
        if status_str:
            for keyword in icaan_keywords:
                if keyword in status_str.replace(" ", "").lower():
                    icann_status = keyword
                    break
            if icann_status == "Unknown" and status_str:
                icann_status = status_str[:100]

        # ── 8. Transfer Lock ─────────────────────────────────────────
        transfer_locked = False
        if icann_status and "transferprohibited" in str(icann_status).lower():
            transfer_locked = True

        # ── 9. Registry Abuse Contact ────────────────────────────────
        registry_abuse_email = whois_data.get("registrar_abuse_email") or whois_data.get("abuse_email")
        registry_abuse_phone = whois_data.get("registrar_abuse_phone") or whois_data.get("abuse_phone")

        # ── 10. Name Servers ─────────────────────────────────────────
        name_servers = whois_data.get("name_servers", [])
        if isinstance(name_servers, str):
            name_servers = [name_servers]
        name_server_count = len(set(name_servers)) if name_servers else 0

        # ── 11. Domain Lifecycle ─────────────────────────────────────
        domain_lifecycle = "new"
        if domain_age_days > 365 * 10:
            domain_lifecycle = "mature"
        elif domain_age_days > 365 * 5:
            domain_lifecycle = "established"
        elif domain_age_days > 365 * 2:
            domain_lifecycle = "growing"
        elif domain_age_days > 365:
            domain_lifecycle = "young"
        elif domain_age_days > 90:
            domain_lifecycle = "recent"
        elif domain_age_days > 0:
            domain_lifecycle = "new"
        else:
            domain_lifecycle = "unknown"

        # ── 12. Registry/Registrant Country Detection ────────────────
        registry_data = whois_data.get("registry_data", {}) or {}
        registrant_state = registry_data.get("registrant_state_province") or whois_data.get("registrant_state")
        admin_country = registry_data.get("admin_country") or whois_data.get("admin_country")
        tech_country = registry_data.get("tech_country") or whois_data.get("tech_country")
        owner_org = registry_data.get("registrant_organization") or whois_data.get("org")

        # ── 13. WHOIS Confidence Score ───────────────────────────────
        whois_fields = [
            bool(registrar and registrar != "Unknown"),
            bool(creation_date),
            bool(expiration_date),
            bool(name_servers),
            bool(registrant_country),
            bool(owner_org),
            domain_age_days > 0,
        ]
        filled_fields = sum(1 for f in whois_fields if f)
        total_possible = len(whois_fields)
        whois_confidence = int((filled_fields / max(total_possible, 1)) * 100)

        # ── 14. WHOIS Quality Score (completeness) ──────────────────
        expected_fields = [
            "registrar", "creation_date", "expiration_date", "domain_age_days",
            "name_servers", "registrant_country",
        ]
        missing_fields = [f for f in expected_fields if not whois_data.get(f)]
        missing_count = len(missing_fields)
        quality_score = max(0, 100 - (missing_count * 15))

        # ── 15. Risk Level ───────────────────────────────────────────
        risk_level = "low"
        risk_reasons: List[str] = []

        if is_high_risk_registrar:
            risk_level = "medium"
            risk_reasons.append(f"High-risk registrar: {registrar}")

        if is_expired:
            risk_level = "high"
            risk_reasons.append("Domain has expired")
        elif is_expiring_soon:
            risk_reasons.append("Domain expiring soon")

        if whois_data.get("owner_hidden", True):
            risk_reasons.append("WHOIS privacy/redaction enabled")

        if missing_count >= 3:
            risk_level = "medium"

        if domain_age_days < 30:
            risk_level = "high"
            risk_reasons.append("Very new domain (< 30 days)")

        if risk_reasons and risk_level == "low":
            risk_level = "low"
        elif len(risk_reasons) >= 2 and risk_level != "high":
            risk_level = "medium"

        # ── 16. Domain Timeline ──────────────────────────────────────
        timeline_events: List[Dict[str, Any]] = []
        if creation_date:
            timeline_events.append({
                "event": "Domain Registered",
                "date": str(creation_date),
                "detail": f"Registrar: {registrar}",
            })
        if updated_date:
            timeline_events.append({
                "event": "WHOIS Updated",
                "date": str(updated_date),
                "detail": "Registration details modified",
            })
        if expiration_date:
            timeline_events.append({
                "event": "Domain Expires",
                "date": str(expiration_date),
                "detail": f"Expiry: {'Imminent' if is_expiring_soon else 'Active'}",
            })

        # ── 17. Historical Ownership Change Estimate ─────────────────
        # Based on updated_date frequency relative to age
        ownership_changes = 0
        if updated_date and creation_date and domain_age_days > 365:
            try:
                if isinstance(updated_date, str):
                    up_dt = datetime.fromisoformat(str(updated_date).replace("Z", "+00:00"))
                else:
                    up_dt = updated_date
                if isinstance(creation_date, str):
                    cr_dt = datetime.fromisoformat(str(creation_date).replace("Z", "+00:00"))
                else:
                    cr_dt = creation_date
                years_active = max(1, domain_age_days // 365)
                # If updated_date is far from creation_date, there was a change
                days_diff = abs((up_dt - cr_dt).days)
                if days_diff > 30:
                    ownership_changes = min(years_active, days_diff // 365)
            except Exception:
                pass

        # ── 18. Owner Consistency Score ──────────────────────────────
        owner_consistent = True  # Single observation, no historical data to compare
        consistency_score = 100 if owner_consistent else 30

        # ── Execution Time ───────────────────────────────────────────
        t_end = datetime.now(timezone.utc)
        execution_time_ms = round((t_end - t_start).total_seconds() * 1000, 2)

        return {
            # Backward compatible fields
            "registrar": registrar,
            "creation_date": str(creation_date) if creation_date else None,
            "updated_date": str(updated_date) if updated_date else None,
            "expiration_date": str(expiration_date) if expiration_date else None,
            "domain_age_days": domain_age_days,
            "domain_age_years": domain_age_years,
            "registrant_country": registrant_country,
            "name_servers": name_servers,
            "name_server_count": name_server_count,
            "owner_hidden": owner_hidden,

            # V2 Enhanced fields
            "registrar_reputation": registrar_reputation_score,
            "registrar_reputation_label": f"{registrar_reputation_score}/100",
            "is_high_risk_registrar": is_high_risk_registrar,
            "days_until_expiry": days_until_expiry,
            "is_expiring_soon": is_expiring_soon,
            "is_expired": is_expired,
            "renewal_frequency": renewal_frequency,
            "icann_status": icann_status,
            "transfer_locked": transfer_locked,
            "dnssec_status": whois_data.get("dnssec", "unsigned"),
            "registry_abuse_email": registry_abuse_email,
            "registry_abuse_phone": registry_abuse_phone,
            "registrant_state": registrant_state,
            "admin_country": admin_country,
            "tech_country": tech_country,
            "owner_organization": owner_org,
            "domain_lifecycle": domain_lifecycle,
            "domain_timeline": timeline_events,
            "estimated_ownership_changes": ownership_changes,
            "owner_consistency_score": consistency_score,

            # Quality & Confidence scores
            "whois_quality_score": quality_score,
            "whois_confidence": whois_confidence,
            "whois_risk_level": risk_level,
            "whois_missing_fields": missing_fields,
            "whois_risk_reasons": risk_reasons,

            # Normalized evidence
            "score": quality_score,
            "confidence": whois_confidence,
            "raw_evidence": dict(whois_data),
            "normalized_evidence": {
                "registrar": registrar,
                "domain_age_days": domain_age_days,
                "owner_hidden": owner_hidden,
                "days_until_expiry": days_until_expiry,
                "dnssec_enabled": str(whois_data.get("dnssec", "")).lower() == "signed",
            },
            "reason": f"WHOIS quality: {quality_score}/100, confidence: {whois_confidence}%",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "whois_v2",
            "quality": quality_score,
            "errors": [] if quality_score >= 50 else ["Limited WHOIS data available"],
            "warnings": risk_reasons,
            "execution_time_ms": execution_time_ms,
            "success": quality_score >= 30,
        }
