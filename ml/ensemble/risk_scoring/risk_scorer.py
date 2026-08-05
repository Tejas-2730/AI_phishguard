"""
PhishGuard – Risk Scoring Engine
===================================
Converts ensemble model output + threat intelligence signals into a
normalised 0–100 risk score with a human-readable risk band.

Scoring formula (components sum to 100):
  ML contribution   (0–50 pts): based on ensemble P(phishing)
  TI contribution   (0–30 pts): based on threat intelligence verdicts
  Heuristic score   (0–20 pts): based on raw feature values

Risk bands:
   0–20   → Safe
  21–50   → Low Risk
  51–75   → Medium Risk
  76–100  → High Risk

Design decisions:
  - The three components are additive and bounded independently so that
    a model with high confidence (50 pts) combined with no threat intel
    data (0 pts) and benign heuristics (0 pts) yields 50/100 – Medium Risk.
    This prevents false High Risk classifications when API keys are missing.
  - Reason strings are generated for every non-zero contributing factor
    so the React dashboard can display a human-readable explanation without
    requiring SHAP for basic risk context.
  - All arithmetic uses integer rounding to avoid floating-point drift in
    the DB CHECK constraint (score BETWEEN 0 AND 100).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


# Risk band definitions
RISK_BANDS: list[tuple[int, int, str, str, str]] = [
    (0,  20,  "safe",        "Safe",        "#4CAF50"),
    (21, 50,  "low_risk",    "Low Risk",    "#8BC34A"),
    (51, 75,  "medium_risk", "Medium Risk", "#FF9800"),
    (76, 100, "high_risk",   "High Risk",   "#F44336"),
]


@dataclass
class RiskScoreResult:
    score: int                            # 0–100
    band: str                             # safe | low_risk | medium_risk | high_risk
    band_label: str                       # human-readable label
    band_color: str                       # hex colour for UI
    ml_contribution: int                  # 0–50
    ti_contribution: int                  # 0–30
    heuristic_contribution: int           # 0–20
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score":                   self.score,
            "band":                    self.band,
            "band_label":              self.band_label,
            "band_color":              self.band_color,
            "ml_contribution":         self.ml_contribution,
            "ti_contribution":         self.ti_contribution,
            "heuristic_contribution":  self.heuristic_contribution,
            "reasons":                 self.reasons,
        }


class RiskScorer:
    """
    Computes the PhishGuard 0–100 risk score from three independent inputs.

    Usage:
        scorer = RiskScorer()
        result = scorer.compute(
            ensemble_prob=0.94,
            threat_intel={"vt_malicious_count": 12, "gsb_is_unsafe": 1, ...},
            features={"domain_age_days": 3, "ssl_is_valid": 0, ...},
        )
        print(result.score, result.band_label, result.reasons)
    """

    def compute(
        self,
        ensemble_prob: float,
        threat_intel: dict[str, Any] | None = None,
        features: dict[str, Any] | None = None,
    ) -> RiskScoreResult:
        """
        Compute the composite risk score.

        Args:
            ensemble_prob: P(phishing) from the ensemble [0.0, 1.0].
            threat_intel:  Dict of threat intelligence feature values.
            features:      Dict of raw feature values from the feature vector.

        Returns:
            RiskScoreResult with score, band, contributions, and reasons.
        """
        reasons: list[str] = []

        ml_pts   = self._ml_component(ensemble_prob, reasons)
        ti_pts   = self._ti_component(threat_intel or {}, reasons)
        heur_pts = self._heuristic_component(features or {}, reasons)

        score = min(100, ml_pts + ti_pts + heur_pts)
        band_name, band_label, band_color = self._get_band(score)

        result = RiskScoreResult(
            score=score,
            band=band_name,
            band_label=band_label,
            band_color=band_color,
            ml_contribution=ml_pts,
            ti_contribution=ti_pts,
            heuristic_contribution=heur_pts,
            reasons=reasons,
        )
        logger.info(
            "Risk score: %d (%s)  ML=%d  TI=%d  H=%d  reasons=%d",
            score, band_label, ml_pts, ti_pts, heur_pts, len(reasons),
        )
        return result

    # ── Component calculators ─────────────────────────────────────────────

    def _ml_component(
        self, prob: float, reasons: list[str]
    ) -> int:
        """
        ML component: 0–50 pts proportional to ensemble probability.

        P(phishing) = 0.0 → 0 pts
        P(phishing) = 0.5 → 12 pts  (uncertain – low contribution)
        P(phishing) = 0.8 → 32 pts
        P(phishing) = 1.0 → 50 pts

        Non-linear mapping: pts = max(0, (prob - 0.5) * 2) * 50
        This means any probability ≤ 0.5 contributes 0 ML points,
        preventing the heuristic component from being overwhelmed.
        """
        pts = int(round(max(0.0, (prob - 0.5) * 2.0) * 50))
        pts = max(0, min(50, pts))

        if prob >= 0.90:
            reasons.append(f"Ensemble model confidence: {prob*100:.1f}% (very high phishing probability)")
        elif prob >= 0.75:
            reasons.append(f"Ensemble model confidence: {prob*100:.1f}% (high phishing probability)")
        elif prob >= 0.50:
            reasons.append(f"Ensemble model confidence: {prob*100:.1f}% (moderate phishing probability)")

        return pts

    def _ti_component(
        self, ti: dict[str, Any], reasons: list[str]
    ) -> int:
        """
        Threat intelligence component: 0–30 pts.

        Points are capped at 30 and distributed across three sources:
          VirusTotal   (0–15 pts): proportional to malicious_count / 90
          Safe Browsing (0–10 pts): 10 if unsafe, else 0
          AbuseIPDB    (0–5 pts):  proportional to confidence_score / 100 * 5
        """
        pts = 0

        # VirusTotal
        vt_mal = int(ti.get("vt_malicious_count", 0) or 0)
        if vt_mal > 0:
            vt_pts = min(15, int(round(vt_mal / 90 * 15)))
            pts += vt_pts
            reasons.append(f"VirusTotal: {vt_mal} security engines flagged this URL")

        vt_rep = float(ti.get("vt_reputation_score", 0) or 0)
        if vt_rep < -20:
            pts = min(pts + 5, 30)
            reasons.append(f"VirusTotal reputation score: {vt_rep:.0f} (very negative)")

        # Google Safe Browsing
        gsb_unsafe = bool(ti.get("gsb_is_unsafe", 0))
        if gsb_unsafe:
            pts = min(pts + 10, 30)
            threat_type = ti.get("gsb_threat_type", "unknown")
            reasons.append(f"Google Safe Browsing: {threat_type} threat detected")

        # AbuseIPDB
        abuse_conf = float(ti.get("abuseipdb_confidence_score", 0) or 0)
        if abuse_conf >= 50:
            ab_pts = min(5, int(round(abuse_conf / 100 * 5)))
            pts = min(pts + ab_pts, 30)
            reasons.append(f"AbuseIPDB confidence score: {abuse_conf:.0f}/100")

        is_tor = bool(ti.get("abuseipdb_is_tor", 0))
        if is_tor:
            pts = min(pts + 3, 30)
            reasons.append("Host IP is a Tor exit node")

        return min(30, pts)

    def _heuristic_component(
        self, features: dict[str, Any], reasons: list[str]
    ) -> int:
        """
        Heuristic component based on raw feature values: 0–20 pts.

        Heuristics drawn from literature:
          domain_age_days < 30:       +8 pts  (new domain – strongest single signal)
          ssl_is_valid == 0:          +5 pts  (invalid/no certificate)
          url_entropy > 4.5:          +3 pts  (high URL entropy, DGA-like)
          has_ip_address == 1:        +2 pts  (raw IP in hostname)
          is_recently_registered == 1:+2 pts  (backup for domain age)
          hidden_iframe_count > 0:    +2 pts  (hidden iframes)
          has_suspicious_keywords == 1:+2 pts
          url_length > 200:           +1 pt   (suspiciously long URL)
          ssl_is_self_signed == 1:    +1 pt   (self-signed certificate)
        Points capped at 20.
        """
        pts = 0

        def _get(key: str, default: Any = 0) -> Any:
            v = features.get(key, default)
            return v if v is not None else default

        # Domain age (strongest single feature)
        domain_age = _get("domain_age_days", 999)
        if domain_age < 7:
            pts += 8
            reasons.append(f"Domain registered {domain_age:.0f} days ago (< 7 days, very suspicious)")
        elif domain_age < 30:
            pts += 6
            reasons.append(f"Domain registered {domain_age:.0f} days ago (recently registered)")
        elif domain_age < 90:
            pts += 3
            reasons.append(f"Domain registered {domain_age:.0f} days ago (< 90 days)")

        # SSL certificate
        if _get("ssl_is_valid") == 0:
            pts += 5
            reasons.append("SSL certificate is invalid or not present")
        elif _get("ssl_cert_age_days", 999) < 30:
            pts += 2
            reasons.append(f"SSL certificate issued {_get('ssl_cert_age_days', 0):.0f} days ago (very new)")

        if _get("ssl_is_self_signed") == 1:
            pts += 1
            reasons.append("SSL certificate is self-signed")

        # URL structure
        entropy = float(_get("url_entropy", 0))
        if entropy > 4.5:
            pts += 3
            reasons.append(f"URL entropy {entropy:.2f} bits/char (algorithmically generated domain)")
        elif entropy > 3.8:
            pts += 1

        if _get("has_ip_address") == 1:
            pts += 2
            reasons.append("URL uses raw IP address instead of domain name")

        url_len = int(_get("url_length", 0))
        if url_len > 200:
            pts += 1
            reasons.append(f"URL length {url_len} characters (unusually long)")

        # Content heuristics
        if int(_get("hidden_iframe_count", 0)) > 0:
            pts += 2
            reasons.append(f"{int(_get('hidden_iframe_count'))} hidden iframe(s) detected on page")

        if _get("has_suspicious_keywords") == 1:
            pts += 2
            reasons.append("Page contains phishing-indicative keywords (verify, login, password reset, etc.)")

        if _get("has_login_form") == 1 and _get("ssl_is_valid") == 0:
            pts += 2
            reasons.append("Login form present on page without valid SSL")

        return min(20, pts)

    # ── Band lookup ───────────────────────────────────────────────────────

    @staticmethod
    def _get_band(score: int) -> tuple[str, str, str]:
        """Return (band_name, band_label, hex_color) for a given score."""
        for lo, hi, name, label, color in RISK_BANDS:
            if lo <= score <= hi:
                return name, label, color
        return "high_risk", "High Risk", "#F44336"
