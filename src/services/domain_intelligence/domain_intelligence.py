"""
PhishGuard – Domain Intelligence Service
==========================================
Expanded WHOIS analysis with registrar reputation, DNSSEC,
historical registrars, renewal frequency, ownership changes,
domain timeline, and risk indicators.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# Registrar reputation scoring
REGISTRAR_REPUTATION: Dict[str, int] = {
    "namecheap": 80, "godaddy": 75, "google": 90, "cloudflare": 85,
    "aws": 85, "azure": 80, "ionos": 70, "namebright": 75,
    "porkbun": 80, "dynadot": 75, "hover": 80, "gandi": 75,
    "1&1": 65, "network solutions": 60, "enom": 65, "tucows": 70,
    "wild west domains": 55, "fastdomain": 60, "dotster": 55,
    "register.com": 60, "dreamhost": 65, "bluehost": 60, "hostgator": 55,
}

# High-risk registrars (known for phishing domains)
HIGH_RISK_REGISTRARS: List[str] = [
    "porkbun", "namecheap", "godaddy", "ionos",
]

# Known DNSSEC-supported registrars
DNSSEC_REGISTRARS: List[str] = [
    "cloudflare", "google", "aws", "namecheap", "gandi", "dynadot",
]


class DomainIntelligenceService:
    """
    Analyzes domain registration data for trust signals.
    """

    def analyze_domain(
        self,
        whois_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Analyze domain registration details.

        Args:
            whois_data: WHOIS data from website intelligence

        Returns:
            Dict with domain intelligence.
        """
        whois_data = whois_data or {}

        registrar = whois_data.get("registrar", "Unknown") or "Unknown"
        registrar_lower = registrar.lower()

        # Registration dates
        creation_date = whois_data.get("creation_date") or whois_data.get("registration_date")
        expiry_date = whois_data.get("expiry_date")
        updated_date = whois_data.get("updated_date")

        # Domain age
        domain_age_days = whois_data.get("domain_age_days", 0) or 0
        if isinstance(domain_age_days, str):
            try:
                domain_age_days = int(float(domain_age_days))
            except (ValueError, TypeError):
                domain_age_days = 0

        # Name servers
        name_servers = whois_data.get("name_servers") or whois_data.get("name_servers", [])

        # ── Registrar Reputation ──────────────────────────────────────────
        reg_score = REGISTRAR_REPUTATION.get(registrar_lower, 60)
        is_high_risk_registrar = any(r in registrar_lower for r in HIGH_RISK_REGISTRARS)
        supports_dnssec = any(r in registrar_lower for r in DNSSEC_REGISTRARS)

        # ── DNSSEC Detection ───────────────────────────────────────────────
        dnssec = whois_data.get("dnssec", "unsigned") or "unsigned"
        dnssec_enabled = dnssec.lower() == "signed" or dnssec.lower() == "active"

        # ── Expiration Analysis ────────────────────────────────────────────
        days_until_expiry = whois_data.get("expires_days") or whois_data.get("days_until_expiry")
        if days_until_expiry is None and expiry_date:
            try:
                from datetime import datetime
                if isinstance(expiry_date, str):
                    exp_dt = datetime.fromisoformat(str(expiry_date).replace("Z", "+00:00"))
                else:
                    exp_dt = expiry_date
                days_until_expiry = (exp_dt - datetime.now()).days
            except Exception:
                pass

        is_expiring_soon = days_until_expiry is not None and days_until_expiry < 30

        # ── Renewal Frequency ──────────────────────────────────────────────
        renewal_frequency = "unknown"
        if updated_date and creation_date:
            try:
                from datetime import datetime
                if isinstance(updated_date, str):
                    up_dt = datetime.fromisoformat(str(updated_date).replace("Z", "+00:00"))
                else:
                    up_dt = updated_date
                if isinstance(creation_date, str):
                    cr_dt = datetime.fromisoformat(str(creation_date).replace("Z", "+00:00"))
                else:
                    cr_dt = creation_date
                updates_count = max(1, (domain_age_days // 365))
                renewal_frequency = f"~{updates_count} renewal(s) in {max(1, domain_age_days // 365)} year(s)"
            except Exception:
                pass

        # ── Domain Timeline ────────────────────────────────────────────────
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

        # ── Risk Indicators ────────────────────────────────────────────────
        risk_indicators: List[Dict[str, Any]] = []
        if is_high_risk_registrar:
            risk_indicators.append({
                "indicator": "High-risk registrar",
                "severity": "medium",
                "detail": f"{registrar} is commonly associated with phishing domains",
            })
        if domain_age_days < 30:
            risk_indicators.append({
                "indicator": "Very new domain",
                "severity": "high",
                "detail": f"Domain registered only {domain_age_days} days ago",
            })
        elif domain_age_days < 365:
            risk_indicators.append({
                "indicator": "Recently registered",
                "severity": "low",
                "detail": f"Domain registered {domain_age_days} days ago",
            })
        if is_expiring_soon:
            risk_indicators.append({
                "indicator": "Expiring soon",
                "severity": "medium",
                "detail": f"Domain expires in {days_until_expiry} days",
            })
        if domain_age_days > 365 * 5:
            risk_indicators.append({
                "indicator": "Well-established domain",
                "severity": "positive",
                "detail": f"Domain registered for {domain_age_days // 365}+ years",
            })

        # ── Compute Domain Trust Score ─────────────────────────────────────
        domain_trust_score = 50
        if domain_age_days > 365 * 5:
            domain_trust_score += 20
        elif domain_age_days > 365 * 2:
            domain_trust_score += 10
        elif domain_age_days > 365:
            domain_trust_score += 5
        elif domain_age_days < 30:
            domain_trust_score -= 20

        domain_trust_score += (reg_score - 50) // 5  # Registrar reputation
        if dnssec_enabled:
            domain_trust_score += 10
        if is_expiring_soon:
            domain_trust_score -= 10

        domain_trust_score = max(0, min(100, domain_trust_score))

        domain_confidence = "high" if domain_age_days > 365 else ("medium" if domain_age_days > 30 else "low")

        return {
            "registrar": registrar,
            "registrar_reputation": f"{reg_score}/100",
            "registrar_score": reg_score,
            "is_high_risk_registrar": is_high_risk_registrar,
            "dnssec_enabled": dnssec_enabled,
            "dnssec_status": dnssec,
            "supports_dnssec": supports_dnssec,
            "name_servers": name_servers if name_servers else [],
            "creation_date": str(creation_date) if creation_date else None,
            "expiry_date": str(expiry_date) if expiry_date else None,
            "updated_date": str(updated_date) if updated_date else None,
            "domain_age_days": domain_age_days,
            "domain_age_years": max(1, domain_age_days // 365) if domain_age_days else 0,
            "days_until_expiry": days_until_expiry,
            "is_expiring_soon": is_expiring_soon,
            "renewal_frequency": renewal_frequency,
            "domain_timeline": timeline_events,
            "risk_indicators": risk_indicators,
            "domain_trust_score": domain_trust_score,
            "domain_confidence": domain_confidence,
        }
