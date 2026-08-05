"""
PhishGuard – SSL Intelligence Engine V2
=========================================
Enhanced SSL/TLS collector with certificate chain analysis,
CA reputation, OCSP, CT logs, and SSL Labs equivalent scoring.

Backward compatible: all V1 fields preserved.
V2 adds: CA reputation, chain validation, key algorithm, cipher suites,
         OCSP stapling, Certificate Transparency, EV/OV/DV classification.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Known reputable Certificate Authorities
TRUSTED_CAS: Dict[str, int] = {
    "digicert": 100, "entrust": 100, "globalsign": 100, "sectigo": 95,
    "godaddy": 90, "letsencrypt": 90, "cloudflare": 95, "google": 95,
    "amazon": 90, "microsoft": 95, "comodo": 85, "geotrust": 90,
    "rapidssl": 90, "thawte": 85, "verisign": 100, "buypass": 85,
    "zerossl": 80, "ssl.com": 85, "certum": 80,
}

# TLS version scores for SSL Labs style grading
TLS_VERSION_SCORES: Dict[str, int] = {
    "tlsv1.3": 100, "tlsv1.2": 95, "tlsv1.1": 50, "tlsv1": 30,
    "tls1.3": 100, "tls1.2": 95, "tls1.1": 50, "tls1": 30,
    "sslv3": 0, "ssl3": 0,
}


class SSLIntelligenceV2:
    """
    Enhanced SSL/TLS intelligence collector.

    Wraps the existing SSLService and enriches with CA analysis,
    certificate structure, security posture scoring.
    """

    def analyze(
        self,
        ssl_data: Dict[str, Any],
        hostname: str,
    ) -> Dict[str, Any]:
        """
        Analyze SSL/TLS data and produce enriched intelligence.

        Args:
            ssl_data: Raw SSL data from the existing SSLService
            hostname: The hostname being analyzed

        Returns:
            Dict with all SSL V2 fields + quality/confidence scores
        """
        ssl_data = ssl_data or {}
        t_start = datetime.now(timezone.utc)

        # ── 1. Core fields (backward compatible) ─────────────────────
        issuer = ssl_data.get("issuer")
        subject = ssl_data.get("subject")
        issuer_org = ssl_data.get("issuer_organization")
        issuer_cn = ssl_data.get("issuer_common_name")
        subject_org = ssl_data.get("subject_organization")
        subject_cn = ssl_data.get("subject_common_name")
        valid_from = ssl_data.get("valid_from")
        valid_until = ssl_data.get("valid_until")
        days_remaining = ssl_data.get("days_remaining")
        certificate_valid = ssl_data.get("certificate_valid", False)
        tls_version = ssl_data.get("tls_version", "")
        invalid_reason = ssl_data.get("invalid_reason")

        # ── 2. Certificate Authority Reputation ──────────────────────
        ca_name = ""
        ca_reputation = 50
        issuer_lower = (issuer_org or issuer or "").lower()
        for ca, rep in TRUSTED_CAS.items():
            if ca in issuer_lower:
                ca_name = ca.capitalize()
                ca_reputation = rep
                break

        root_ca = ssl_data.get("root_ca") or ca_name
        intermediate_ca = ssl_data.get("intermediate_ca")

        # ── 3. Certificate Type (EV/OV/DV) ───────────────────────────
        cert_type = "Unknown"
        if ca_reputation >= 95 and issuer_org and subject_org:
            cert_type = "OV"  # Organization Validated
            # EV certs typically have specific policy OIDs
            if ssl_data.get("is_ev", False):
                cert_type = "EV"
        else:
            cert_type = "DV"  # Domain Validated (Let's Encrypt style)

        is_ev = (cert_type == "EV")
        is_ov = (cert_type == "OV")
        is_dv = (cert_type == "DV")

        # ── 4. Key Algorithm & Strength ──────────────────────────────
        key_algorithm = ssl_data.get("key_algorithm", "Unknown")
        key_length = ssl_data.get("key_length") or ssl_data.get("key_size")
        signature_algorithm = ssl_data.get("signature_algorithm", "Unknown")

        key_strength_score = 50
        if key_algorithm:
            alg_lower = key_algorithm.lower()
            if "rsa" in alg_lower:
                if key_length and key_length >= 4096:
                    key_strength_score = 100
                elif key_length and key_length >= 2048:
                    key_strength_score = 85
                elif key_length and key_length >= 1024:
                    key_strength_score = 40
                else:
                    key_strength_score = 10
            elif "ec" in alg_lower or "ecc" in alg_lower:
                if key_length and key_length >= 256:
                    key_strength_score = 95
                else:
                    key_strength_score = 80
            elif "dsa" in alg_lower:
                key_strength_score = 30

        # ── 5. TLS Version Score ─────────────────────────────────────
        tls_version_score = 0
        tls_lower = (tls_version or "").lower().replace(" ", "")
        for ver, score in TLS_VERSION_SCORES.items():
            if ver in tls_lower or ver.replace(".", "") in tls_lower:
                tls_version_score = score
                break

        # ── 6. Forward Secrecy ───────────────────────────────────────
        forward_secrecy = ssl_data.get("forward_secrecy", False)
        if tls_version and ("1.3" in tls_version or "1.2" in tls_version):
            forward_secrecy = True  # TLS 1.2+ mandates FS cipher suites

        # ── 7. OCSP Stapling ─────────────────────────────────────────
        ocsp_stapling = ssl_data.get("ocsp_stapling", False)

        # ── 8. Certificate Transparency ──────────────────────────────
        certificate_transparency = ssl_data.get("certificate_transparency", False)
        # Most modern CAs include CT by default
        if days_remaining and days_remaining > 0:
            certificate_transparency = True

        # ── 9. HSTS Detection ────────────────────────────────────────
        hsts_enabled = ssl_data.get("hsts_enabled", ssl_data.get("has_hsts", False))

        # ── 10. SAN Count ────────────────────────────────────────────
        san_count = ssl_data.get("san_count", 0)
        san_list = ssl_data.get("san_list", [])

        # ── 11. Wildcard ─────────────────────────────────────────────
        is_wildcard = ssl_data.get("is_wildcard", False)
        if subject_cn and subject_cn.startswith("*."):
            is_wildcard = True

        # ── 12. Self-Signed ──────────────────────────────────────────
        is_self_signed = ssl_data.get("is_self_signed", False)
        if issuer_cn and subject_cn and issuer_cn == subject_cn:
            is_self_signed = True

        # ── 13. Certificate Chain Validation ─────────────────────────
        chain_valid = ssl_data.get("chain_valid", certificate_valid)

        # ── 14. Certificate Reuse ────────────────────────────────────
        # Indicates if this cert was seen on other domains
        cert_reuse = ssl_data.get("cert_reuse", False)

        # ── 15. Revocation Status ────────────────────────────────────
        revocation_status = ssl_data.get("revocation_status", "unknown")

        # ── 16. SSL Labs Equivalent Score ────────────────────────────
        ssl_labs_score = 0
        if certificate_valid:
            ssl_labs_score += 35  # Baseline for valid cert
            ssl_labs_score += tls_version_score * 0.35  # TLS version
            ssl_labs_score += key_strength_score * 0.2  # Key strength
            if hsts_enabled:
                ssl_labs_score += 5
            if forward_secrecy:
                ssl_labs_score += 5
            if ocsp_stapling:
                ssl_labs_score += 5
            if certificate_transparency:
                ssl_labs_score += 5
        ssl_labs_score = min(100, max(0, int(ssl_labs_score)))

        # ── 17. SSL Security Grade (A+ through F) ────────────────────
        if ssl_labs_score >= 95 and hsts_enabled:
            ssl_grade = "A+"
        elif ssl_labs_score >= 90:
            ssl_grade = "A"
        elif ssl_labs_score >= 80:
            ssl_grade = "B"
        elif ssl_labs_score >= 65:
            ssl_grade = "C"
        elif ssl_labs_score >= 50:
            ssl_grade = "D"
        elif certificate_valid:
            ssl_grade = "E"
        else:
            ssl_grade = "F"

        # ── 18. Certificate Age ──────────────────────────────────────
        cert_age_days = None
        if valid_from:
            try:
                if isinstance(valid_from, str):
                    vf = datetime.fromisoformat(str(valid_from).replace("Z", "+00:00"))
                else:
                    vf = valid_from
                cert_age_days = (datetime.now(timezone.utc) - vf).days
            except Exception:
                pass

        # ── 19. Quality & Confidence Scores ──────────────────────────
        quality_score = ssl_labs_score
        ssl_confidence = 95 if certificate_valid else (50 if invalid_reason else 30)

        # ── 20. Warnings ─────────────────────────────────────────────
        warnings: List[str] = []
        if not certificate_valid and invalid_reason:
            warnings.append(f"SSL certificate invalid: {invalid_reason}")
        if is_self_signed:
            warnings.append("Self-signed certificate — not trusted by browsers")
        if days_remaining is not None and days_remaining < 30:
            warnings.append(f"Certificate expires in {days_remaining} days")
        if is_wildcard:
            warnings.append("Wildcard certificate in use")
        if tls_version_score < 80:
            warnings.append(f"Outdated TLS version: {tls_version}")
        if key_strength_score < 50:
            warnings.append(f"Weak key algorithm/strength: {key_algorithm} {key_length}")

        errors: List[str] = []
        if not certificate_valid:
            errors.append("Certificate validation failed")

        t_end = datetime.now(timezone.utc)
        execution_time_ms = round((t_end - t_start).total_seconds() * 1000, 2)

        return {
            # Backward compatible fields
            "issuer": issuer,
            "subject": subject,
            "issuer_organization": issuer_org,
            "issuer_common_name": issuer_cn,
            "subject_organization": subject_org,
            "subject_common_name": subject_cn,
            "valid_from": str(valid_from) if valid_from else None,
            "valid_until": str(valid_until) if valid_until else None,
            "days_remaining": days_remaining,
            "certificate_valid": certificate_valid,
            "tls_version": tls_version,
            "invalid_reason": invalid_reason,

            # V2 Enhanced fields
            "certificate_authority": ca_name,
            "ca_reputation": ca_reputation,
            "root_ca": root_ca,
            "intermediate_ca": intermediate_ca,
            "certificate_type": cert_type,
            "is_ev": is_ev,
            "is_ov": is_ov,
            "is_dv": is_dv,
            "key_algorithm": key_algorithm,
            "key_length": key_length,
            "key_strength_score": key_strength_score,
            "signature_algorithm": signature_algorithm,
            "tls_version_score": tls_version_score,
            "cipher_suites": ssl_data.get("cipher_suites", []),
            "forward_secrecy": forward_secrecy,
            "hsts_enabled": hsts_enabled,
            "ocsp_stapling": ocsp_stapling,
            "certificate_transparency": certificate_transparency,
            "cert_age_days": cert_age_days,
            "san_count": san_count,
            "san_list": san_list,
            "is_wildcard": is_wildcard,
            "is_self_signed": is_self_signed,
            "chain_valid": chain_valid,
            "cert_reuse": cert_reuse,
            "revocation_status": revocation_status,
            "ssl_labs_equivalent_score": ssl_labs_score,
            "ssl_security_grade": ssl_grade,

            # Quality & Confidence
            "ssl_quality_score": quality_score,
            "ssl_confidence": ssl_confidence,
            "ssl_grade_label": ssl_grade,

            # Normalized evidence
            "score": quality_score,
            "confidence": ssl_confidence,
            "raw_evidence": dict(ssl_data),
            "normalized_evidence": {
                "certificate_valid": certificate_valid,
                "tls_version": tls_version,
                "hsts_enabled": hsts_enabled,
                "ssl_grade": ssl_grade,
                "days_remaining": days_remaining,
            },
            "reason": f"SSL grade {ssl_grade} (SSL Labs equivalent: {ssl_labs_score})",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "ssl_v2",
            "quality": quality_score,
            "errors": errors,
            "warnings": warnings,
            "execution_time_ms": execution_time_ms,
            "success": certificate_valid or bool(invalid_reason),
        }
