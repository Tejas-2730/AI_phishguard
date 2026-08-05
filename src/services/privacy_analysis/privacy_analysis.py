import re
import logging
from typing import Any, Dict, List

from src.services.evidence_engine.evidence_engine import (
    EvidenceItem,
    EvidenceSource,
    TrustCategory,
    compute_grade,
)

logger = logging.getLogger(__name__)

class PrivacyAnalysisService:
    # Session replay platforms that record user behavior
    SESSION_REPLAY_PLATFORMS = [
        "fullstory", "hotjar", "sessioncam", "luckyorange", "crazyegg",
        "mouseflow", "clicktale", "inspectlet", "smartlook", "cux",
        "logrocket", "sessionstack", "openreplay", "replayscout",
    ]
    
    def analyze_privacy(self, html_body: str) -> Dict[str, Any]:
        """
        Scans DOM script tags and policies to compile privacy ratings
        with formal A+ through F grading.
        Enhanced with session replay detection and cross-site request analysis.
        """
        evidence: List[EvidenceItem] = []

        # 1. Statements disclosure check
        privacy_policy = bool(re.search(r"privacy[\s_\-]?policy", html_body, re.I))
        cookie_policy = bool(re.search(r"cookie[\s_\-]?policy", html_body, re.I))

        if privacy_policy:
            evidence.append(EvidenceItem.positive(
                "Privacy Policy found on website",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.9,
                recommendation="Verify the policy covers data collection, sharing, and retention practices.",
            ))
        else:
            evidence.append(EvidenceItem.negative(
                "No Privacy Policy found",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.9,
                recommendation="Avoid sharing personal information if no privacy policy exists.",
            ))

        if cookie_policy:
            evidence.append(EvidenceItem.positive(
                "Cookie Policy detected",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.85,
            ))
        else:
            evidence.append(EvidenceItem.negative(
                "No Cookie Policy detected",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.85,
                recommendation="GDPR/CCPA compliance may be incomplete without a cookie policy.",
            ))

        # 2. Tracking/Analytics services
        trackers = re.findall(r"(google-analytics\.com|googletagmanager\.com|doubleclick|segment\.io|facebook\.net|mixpanel|hotjar|amplitude)", html_body, re.I)
        trackers_count = len(trackers)

        if trackers_count > 0:
            evidence.append(EvidenceItem.neutral(
                f"{trackers_count} tracking/analytics service(s) detected",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.85,
                recommendation="Review what data each tracker collects and whether consent is obtained.",
            ))
        else:
            evidence.append(EvidenceItem.positive(
                "No third-party tracking scripts detected",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.7,
            ))

        # 3. Ad scripts
        ads = re.findall(r"(adsbygoogle|amazon-adsystem|adservice|doubleclick\.net/ddm|adnxs|adroll)", html_body, re.I)
        ads_count = len(ads)

        if ads_count > 3:
            evidence.append(EvidenceItem.negative(
                f"{ads_count} ad networks detected — heavy ad monetization",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.8,
                recommendation="Heavy advertising may indicate data monetization practices.",
            ))
        elif ads_count > 0:
            evidence.append(EvidenceItem.neutral(
                f"{ads_count} ad network(s) detected",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.8,
            ))

        # 4. Fingerprinting indications
        fingerprinting_detected = bool(re.search(r"(fingerprintjs|clientjs|getClientRects|canvas\.toDataURL|canvas\.getImageData)", html_body, re.I))

        if fingerprinting_detected:
            evidence.append(EvidenceItem.negative(
                "Browser fingerprinting scripts detected",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.85,
                recommendation="Fingerprinting is invasive and often used for tracking without consent.",
            ))

        # 5. Session Replay detection (Phase 6 Module 7)
        session_replay_detected = False
        for platform in self.SESSION_REPLAY_PLATFORMS:
            if re.search(rf"{platform}", html_body, re.I):
                session_replay_detected = True
                break
        
        if session_replay_detected:
            evidence.append(EvidenceItem.negative(
                "Session replay script detected — records keystrokes and mouse movements",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.9,
                recommendation="Session replay tools record user behavior. This is highly invasive for sensitive sites.",
            ))
        
        # 6. Cross-site request detection
        cross_site_patterns = re.findall(
            r"(access-control-allow-origin: \*|crossorigin|cross\s*site|postmessage|withcredentials)", html_body, re.I
        )
        cross_site_requests_detected = len(cross_site_patterns) > 2
        if cross_site_requests_detected:
            evidence.append(EvidenceItem.negative(
                "Excessive cross-site request patterns detected",
                EvidenceSource.PRIVACY_ANALYSIS,
                TrustCategory.PRIVACY,
                confidence=0.7,
                recommendation="Cross-site requests can be used to track users across different websites.",
            ))

        # Third party resource requirements estimation
        third_party_reqs = trackers_count + ads_count + (4 if fingerprinting_detected else 1) + (3 if session_replay_detected else 0)

        # Privacy score calculation
        score = 100
        if not privacy_policy: score -= 30
        if not cookie_policy: score -= 10
        score -= min(30, trackers_count * 5)
        score -= min(20, ads_count * 4)
        if fingerprinting_detected: score -= 15
        if session_replay_detected: score -= 20
        if cross_site_requests_detected: score -= 10
        score = max(0, score)

        # Map score to formal A+ through F Privacy Grade
        grade = compute_grade(score)

        # Summary reasoning
        if grade in ("A+", "A", "A-"):
            reasoning = "Strong privacy practices with policies, minimal trackers, and no fingerprinting."
        elif grade in ("B+", "B", "B-"):
            reasoning = "Moderate privacy — some trackers detected but policies are in place."
        elif grade in ("C+", "C", "C-"):
            reasoning = "Privacy concerns — missing policies or excessive tracking detected."
        elif grade in ("D+", "D", "D-"):
            reasoning = "Poor privacy — multiple trackers, ads, and missing disclosures."
        else:
            reasoning = "Critical privacy issues — no policies and heavy tracking."

        evidence_confidence = "high" if len([e for e in evidence if e.confidence >= 0.8]) >= 2 else "medium"

        return {
            "privacy_policy_exists": privacy_policy,
            "cookie_policy_exists": cookie_policy,
            "trackers_count": trackers_count,
            "ads_count": ads_count,
            "third_party_requests": third_party_reqs,
            "fingerprinting_detected": fingerprinting_detected,
            "privacy_score": score,
            "privacy_grade": grade,
            "privacy_grade_label": grade,
            "reasoning": reasoning,
            "evidence_confidence": evidence_confidence,
            "evidence": [e.to_dict() for e in evidence],
            "details": {
                "has_privacy_policy": privacy_policy,
                "has_cookie_policy": cookie_policy,
                "trackers_found": trackers_count,
                "ads_found": ads_count,
                "fingerprinting": fingerprinting_detected,
            },
        }
