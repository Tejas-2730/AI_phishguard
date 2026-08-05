"""
PhishGuard – Global Reputation Engine
=======================================
Computes a Global Reputation Score (0–100) from objective signals:

  - Domain age reputation (older = higher)
  - Registrar reputation
  - Hosting reputation (cloud provider, ASN quality)
  - Threat intelligence (no malware = higher)
  - DNS stability (DNSSEC, name server count)
  - SSL history (valid, properly configured)
  - Popularity / traffic estimates
  - Brand recognition
  - Community reputation (no reports = higher)

NO hardcoded domain allowlists.  Reputation is derived purely from
signal data that any domain can earn through consistent good behavior.

Every scoring step produces a human-readable explanation.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# Reputable hosting providers / clouds (by ASN organization patterns)
HIGH_REPUTATION_ASNS: List[str] = [
    "amazon", "aws", "google cloud", "gcp", "microsoft azure", "azure",
    "cloudflare", "fastly", "akamai", "digitalocean",
]

# Registrars with strong security practices
HIGH_REPUTATION_REGISTRARS: List[str] = [
    "cloudflare", "google", "aws", "namecheap", "gandi",
    "dynadot", "porkbun", "hover",
]


class GlobalReputationService:
    """Computes a global reputation score from diverse objective signals."""

    def compute_reputation(
        self,
        domain_age_days: int = 0,
        registrar: str = "Unknown",
        hosting_provider: str = "Unknown",
        cloud_provider: str = "Unknown",
        asn_org: Optional[str] = None,
        hosting_type: str = "Unknown",
        ssl_valid: bool = False,
        dnssec_enabled: bool = False,
        name_server_count: int = 0,
        vt_malicious: int = 0,
        gsb_unsafe: bool = False,
        abuse_confidence: int = 0,
        popularity_score: int = 0,
        brand_recognition: float = 0.0,
        community_reports: int = 0,
        has_hsts: bool = False,
        has_csp: bool = False,
    ) -> Dict[str, Any]:
        """
        Compute a global reputation score (0–100).

        Each signal contributes independently.  The result is the
        weighted sum of all signals, clamped to [0, 100].

        Returns a dict with:
          - overall_score: int
          - confidence: str (high / medium / low)
          - factors: list of {factor, score, impact, explanation}
        """
        factors: List[Dict[str, Any]] = []

        # ── 1. Domain Age Reputation (max impact: +30) ──────────────
        age_score, age_exp = self._score_domain_age(domain_age_days)
        factors.append({
            "factor": "domain_age",
            "score": age_score,
            "max_possible": 30,
            "explanation": age_exp,
        })

        # ── 2. Registrar Reputation (max impact: +10) ───────────────
        reg_score, reg_exp = self._score_registrar_reputation(registrar)
        factors.append({
            "factor": "registrar_reputation",
            "score": reg_score,
            "max_possible": 10,
            "explanation": reg_exp,
        })

        # ── 3. Hosting / ASN Reputation (max impact: +15) ───────────
        host_score, host_exp = self._score_hosting_reputation(
            hosting_provider, cloud_provider, asn_org, hosting_type,
        )
        factors.append({
            "factor": "hosting_reputation",
            "score": host_score,
            "max_possible": 15,
            "explanation": host_exp,
        })

        # ── 4. Threat Intelligence Cleanliness (max impact: +15) ────
        ti_score, ti_exp = self._score_threat_intel(
            vt_malicious, gsb_unsafe, abuse_confidence,
        )
        factors.append({
            "factor": "threat_intel_cleanliness",
            "score": ti_score,
            "max_possible": 15,
            "explanation": ti_exp,
        })

        # ── 5. DNS Stability (max impact: +10) ──────────────────────
        dns_score, dns_exp = self._score_dns_stability(dnssec_enabled, name_server_count)
        factors.append({
            "factor": "dns_stability",
            "score": dns_score,
            "max_possible": 10,
            "explanation": dns_exp,
        })

        # ── 6. SSL / Security Posture (max impact: +10) ─────────────
        ssl_score, ssl_exp = self._score_ssl_posture(ssl_valid, has_hsts, has_csp)
        factors.append({
            "factor": "ssl_security_posture",
            "score": ssl_score,
            "max_possible": 10,
            "explanation": ssl_exp,
        })

        # ── 7. Popularity / Brand Recognition (max impact: +5) ──────
        pop_score, pop_exp = self._score_popularity(popularity_score, brand_recognition)
        factors.append({
            "factor": "popularity_brand",
            "score": pop_score,
            "max_possible": 5,
            "explanation": pop_exp,
        })

        # ── 8. Community Reputation (max impact: +5) ────────────────
        comm_score, comm_exp = self._score_community(community_reports)
        factors.append({
            "factor": "community_reputation",
            "score": comm_score,
            "max_possible": 5,
            "explanation": comm_exp,
        })

        # ── Compute overall weighted score ──────────────────────────
        # Each factor already contributes its weighted portion
        overall = sum(f["score"] for f in factors)
        overall = max(0, min(100, overall))

        # ── Confidence ──────────────────────────────────────────────
        signal_count = sum(1 for f in factors if f["score"] > 0)
        if signal_count >= 5:
            confidence = "high"
        elif signal_count >= 3:
            confidence = "medium"
        else:
            confidence = "low"

        return {
            "overall_score": overall,
            "confidence": confidence,
            "signal_count": signal_count,
            "factors": factors,
            "summary": self._generate_summary(overall, factors),
        }

    def _score_domain_age(self, days: int) -> Tuple[int, str]:
        """Score domain age on a 0–30 scale."""
        if days >= 365 * 20:  # 20+ years
            return 30, "Domain registered for 20+ years — exceptional longevity and stability."
        elif days >= 365 * 10:  # 10+ years
            return 28, "Domain registered for 10+ years — very well established."
        elif days >= 365 * 5:  # 5+ years
            return 22, "Domain registered for 5+ years — well established."
        elif days >= 365 * 2:  # 2+ years
            return 15, "Domain registered for 2+ years — moderately established."
        elif days >= 365:  # 1+ year
            return 8, "Domain registered for 1+ year — gaining history."
        elif days >= 90:
            return 3, "Domain registered less than a year ago — limited history."
        elif days > 0:
            return 0, "Domain registered very recently — no historical reputation."
        else:
            return 0, "Domain age unknown — cannot assess historical reputation."

    def _score_registrar_reputation(self, registrar: str) -> Tuple[int, str]:
        """Score registrar reputation on a 0–10 scale."""
        reg_lower = registrar.lower()
        if any(r == reg_lower for r in HIGH_REPUTATION_REGISTRARS):
            return 10, f"Registrar '{registrar}' has strong security practices and reputation."
        if reg_lower in ("godaddy", "ionos"):
            return 5, f"Registrar '{registrar}' is widely used with moderate reputation."
        if registrar == "Unknown":
            return 0, "Registrar unknown — cannot assess reputation."
        return 6, f"Registrar '{registrar}' has acceptable reputation."

    def _score_hosting_reputation(
        self,
        hosting_provider: str,
        cloud_provider: str,
        asn_org: Optional[str],
        hosting_type: str,
    ) -> Tuple[int, str]:
        """Score hosting/ASN reputation on a 0–15 scale."""
        provider_lower = (hosting_provider + " " + (cloud_provider or "")).lower()
        asn_lower = (asn_org or "").lower()

        # Check for top-tier cloud providers
        for high_rep in ["aws", "amazon", "google cloud", "gcp", "azure", "cloudflare"]:
            if high_rep in provider_lower or high_rep in asn_lower:
                return 15, f"Top-tier cloud infrastructure ({cloud_provider or hosting_provider})."

        # Check for other reputable providers
        for rep in ["digitalocean", "linode", "vultr", "hetzner", "ovh", "fastly", "akamai"]:
            if rep in provider_lower or rep in asn_lower:
                return 12, f"Reputable hosting provider ({hosting_provider})."

        # Dedicated/VPS is better than shared
        if "dedicated" in hosting_type.lower() or "vps" in hosting_type.lower():
            return 8, f"Dedicated/VPS hosting provides infrastructure stability."
        if "shared" in hosting_type.lower():
            return 3, "Shared hosting — higher neighbour risk, lower infrastructure control."
        return 0, "Hosting provider unknown — cannot assess infrastructure reputation."

    def _score_threat_intel(
        self,
        vt_malicious: int,
        gsb_unsafe: bool,
        abuse_confidence: int,
    ) -> Tuple[int, str]:
        """Score threat intel cleanliness on a 0–15 scale."""
        if vt_malicious > 0 or gsb_unsafe or abuse_confidence >= 50:
            # Any threat intel flags significantly reduce reputation
            return 0, "Threat intelligence flags detected — reputation is negatively impacted."
        # Clean across all providers
        reasons = []
        if vt_malicious == 0:
            reasons.append("VirusTotal: No malicious detections")
        if not gsb_unsafe:
            reasons.append("Google Safe Browsing: No threats detected")
        if abuse_confidence < 50:
            reasons.append("AbuseIPDB: No abuse reports")
        return 15, "Clean across all threat intelligence providers. " + "; ".join(reasons)

    def _score_dns_stability(self, dnssec_enabled: bool, ns_count: int) -> Tuple[int, str]:
        """Score DNS stability on a 0–10 scale."""
        score = 0
        parts = []
        if dnssec_enabled:
            score += 6
            parts.append("DNSSEC enabled")
        else:
            parts.append("DNSSEC not detected")

        if ns_count >= 2:
            score += min(4, ns_count * 2)
            parts.append(f"{ns_count} name servers provide redundancy")
        elif ns_count == 1:
            score += 1
            parts.append("Single name server — no redundancy")
        else:
            parts.append("Name server count unknown")

        return score, "DNS stability: " + "; ".join(parts) + "."

    def _score_ssl_posture(
        self, ssl_valid: bool, has_hsts: bool, has_csp: bool,
    ) -> Tuple[int, str]:
        """Score SSL / security posture on a 0–10 scale."""
        score = 0
        parts = []
        if ssl_valid:
            score += 4
            parts.append("Valid SSL certificate")
        else:
            parts.append("No valid SSL certificate")

        if has_hsts:
            score += 3
            parts.append("HSTS enabled")
        if has_csp:
            score += 3
            parts.append("CSP configured")

        return score, "Security posture: " + "; ".join(parts) + "."

    def _score_popularity(self, pop_score: int, brand_recognition: float) -> Tuple[int, str]:
        """Score popularity / brand on a 0–5 scale."""
        if pop_score >= 90 and brand_recognition >= 90:
            return 5, "Global top-tier popularity — widely recognized brand."
        elif pop_score >= 70:
            return 4, "High popularity — significant web presence."
        elif pop_score >= 40:
            return 2, "Moderate popularity — established niche presence."
        elif pop_score > 0:
            return 1, "Low popularity — limited web presence."
        return 0, "Popularity unknown."

    def _score_community(self, reports: int) -> Tuple[int, str]:
        """Score community reputation on a 0–5 scale."""
        if reports == 0:
            return 5, "No community complaints — clean reputation."
        elif reports <= 3:
            return 3, f"{reports} community report(s) — minor concerns."
        else:
            return 0, f"{reports} community reports — significant concerns."

    def _generate_summary(self, overall: int, factors: List[Dict]) -> str:
        """Generate a human-readable summary of the reputation."""
        if overall >= 90:
            return f"Exceptional global reputation ({overall}/100). Strong across all measured signals."
        elif overall >= 75:
            return f"Strong global reputation ({overall}/100). Most signals are positive."
        elif overall >= 55:
            return f"Moderate global reputation ({overall}/100). Some signals are neutral or unknown."
        elif overall >= 35:
            return f"Weak global reputation ({overall}/100). Several negative signals detected."
        else:
            return f"Poor global reputation ({overall}/100). Significant negative signals present."
