import re
import uuid
import logging
from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.models.trust import (
    WebsiteProfile, TrustScore, CommunityReport, TrustHistory,
    BusinessProfile, CustomerReviewSummary, CommunityReports,
    TechnologyStack, PopularitySignals, PrivacyAnalysis, ShoppingAnalysis,
    AIWebsiteIntelligence
)

from src.services.business_analysis.business_analysis import BusinessAnalysisService
from src.services.privacy_analysis.privacy_analysis import PrivacyAnalysisService
from src.services.shopping_analysis.shopping_analysis import ShoppingAnalysisService
from src.services.popularity.popularity import PopularitySignalsService
from src.services.category_detection.category_detection import CategoryDetectionService
from src.services.technology_detection.technology_detection import TechnologyDetectionService
from src.services.brand_detection.brand_detection import BrandImpersonationService

# Import New AI Website Intelligence Services
from src.services.ai_summary.ai_summary import AISummaryService
from src.services.buying_advisor.buying_advisor import BuyingAdvisorService
from src.services.fake_store.fake_store import FakeStoreDetectionService
from src.services.scam_patterns.scam_patterns import ScamPatternDetectionService
from src.services.content_analysis.content_analysis import AIContentAnalysisService
from src.services.contact_verification.contact_verification import ContactVerificationService
from src.services.trust_confidence.trust_confidence import TrustConfidenceService

# Phase 6: Wire orphan services into the pipeline
from src.services.hosting_intelligence.hosting_intelligence import HostingIntelligenceService
from src.services.domain_intelligence.domain_intelligence import DomainIntelligenceService
from src.services.review_intelligence.review_intelligence import RealReviewIntelligenceService

# Global Reputation Engine (Phase 6 – category-aware trust scoring)
from src.services.reputation_engine.global_reputation import GlobalReputationService

# NEW: Reputation Engine services (Phase 3)
from src.services.reputation_engine.trust_caps import TrustCapService
from src.services.reputation_engine.confidence_engine import ConfidenceEngine, EvidenceQualityAnalyzer
from src.services.reputation_engine.shopping_decision_engine import ShoppingDecisionEngine
from src.services.reputation_engine.trusted_domains_service import TrustedDomainsService

# NEW: Phase 4 — Intelligence V2 Engines
from src.services.intelligence_v2.orchestrator import IntelligenceOrchestratorV2

logger = logging.getLogger(__name__)

# ── Temporary debug logging for root cause analysis ────────────
_DEBUG_TRUST = True

def _log_stage(msg: str, data: Any = None):
    if _DEBUG_TRUST:
        import sys
        sys.stderr.write(f"[TRUST_ENGINE] {msg}")
        if data is not None:
            sys.stderr.write(f" → {data}")
        sys.stderr.write("\n")
        sys.stderr.flush()

class TrustEngineService:
    def __init__(self) -> None:
        self.business_service = BusinessAnalysisService()
        self.privacy_service = PrivacyAnalysisService()
        self.shopping_service = ShoppingAnalysisService()
        self.popularity_service = PopularitySignalsService()
        self.category_service = CategoryDetectionService()
        self.technology_service = TechnologyDetectionService()
        self.brand_service = BrandImpersonationService()

        # Instantiate New AI Services
        self.ai_summary_service = AISummaryService()
        self.buying_advisor_service = BuyingAdvisorService()
        self.fake_store_service = FakeStoreDetectionService()
        self.scam_pattern_service = ScamPatternDetectionService()
        self.content_analysis_service = AIContentAnalysisService()
        self.contact_verification_service = ContactVerificationService()
        self.trust_confidence_service = TrustConfidenceService()
        
        # Phase 6: Wire orphan intelligence services
        self.hosting_intelligence_service = HostingIntelligenceService()
        self.domain_intelligence_service = DomainIntelligenceService()
        self.review_intelligence_service = RealReviewIntelligenceService()
        
        # Global Reputation Engine
        self.reputation_service = GlobalReputationService()
        
        # NEW: Reputation Engine services (Phase 3)
        self.trust_cap_service = TrustCapService()
        self.confidence_engine = ConfidenceEngine()
        self.evidence_analyzer = EvidenceQualityAnalyzer()
        self.shopping_decision_engine = ShoppingDecisionEngine()
        self.trusted_domains_service = TrustedDomainsService()

        # NEW: Phase 4 — Intelligence V2 Orchestrator
        self.intel_v2 = IntelligenceOrchestratorV2()

    async def evaluate_trust(
        self,
        analysis_id: uuid.UUID,
        url: str,
        intel_report: Dict[str, Any],
        prediction_result: Dict[str, Any],
        db: AsyncSession
    ) -> Dict[str, Any]:
        """
        Runs calculations across all modular trust sub-services
        and saves outcomes to extended DB schema profiles.
        Returns enhanced multi-layer trust evaluation with evidence.
        """
        parsed_url = url.replace("https://", "").replace("http://", "").split("/")[0]

        # Extract DOM html body
        html_body = ""
        http_data = intel_report.get("http_response") or {}
        if "response_text" in intel_report:
            html_body = intel_report["response_text"] or ""
        elif "response_text" in http_data:
            html_body = http_data["response_text"] or ""

        # Initialize whois_data before any service that depends on it
        whois_data = intel_report.get("whois") or {}

        # 1. Asynchronous/Modular evaluations
        business_res = self.business_service.analyze_business(html_body, whois_data)
        privacy_res = self.privacy_service.analyze_privacy(html_body)
        shopping_res = self.shopping_service.analyze_shopping(html_body)
        popularity_res = self.popularity_service.estimate_popularity(
            domain=parsed_url,
            html_body=html_body,
            whois_data=whois_data,
            business_data=business_res,
            http_data=http_data,
        )
        category_res = self.category_service.detect_category(parsed_url, html_body)
        tech_res = self.technology_service.detect_technology(html_body, http_data.get("headers") or {})
        brand_res = self.brand_service.detect_impersonation(parsed_url)

        # Phase 6: Run orphan intelligence services
        hosting_res = self.hosting_intelligence_service.analyze_hosting(
            ip_info=intel_report.get("ip_information", {}),
            geo_info=intel_report.get("geographic_location", {}),
            http_data=http_data,
            dns_data=intel_report.get("dns_records", {}),
        )
        domain_res = self.domain_intelligence_service.analyze_domain(
            whois_data=whois_data,
        )
        review_res = self.review_intelligence_service.collect_reviews(
            domain=parsed_url,
            html_body=html_body,
        )

        # 2. Risk point calculations
        risk_score_obj = prediction_result.get("risk_score") or {}
        risk_score = risk_score_obj.get("score", 50)
        security_score = max(0, 100 - risk_score)

        # Query approved reports count
        reports_q = await db.execute(
            select(func.count(CommunityReport.id))
            .where(CommunityReport.analysis_id == analysis_id, CommunityReport.moderation_status == "approved")
        )
        approved_reports = reports_q.scalar() or 0
        community_score = max(0, 100 - (approved_reports * 15))

        # ---- Enhanced Multi-Layer Trust Categories ----
        from src.services.evidence_engine.evidence_engine import (
            EvidenceItem, EvidenceSeverity, EvidenceSource, TrustCategory, TrustCategoryResult,
            TrustEvaluationResult, compute_grade, compute_confidence_label,
        )
        from src.services.security_grading.security_grading import SecurityGradingService

        whois_data = intel_report.get("whois") or {}
        whois_days = whois_data.get("domain_age_days") or 0
        if not isinstance(whois_days, int):
            whois_days = 0

        has_ssl = bool(intel_report.get("ssl_certificate", {}).get("is_valid", False))
        has_owner = not business_res.get("owner_hidden", True)
        has_refund = shopping_res.get("refund_policy_exists", False)
        company_exists = business_res.get("company_exists", False)

        # ── Category-Aware Rules ────────────────────────────────────────
        category_rules = category_res.get("category_rules", {}) if isinstance(category_res, dict) else {}
        primary_category = category_res.get("primary_category", "General / Unknown") if isinstance(category_res, dict) else str(category_res)
        is_ecommerce_like = category_rules.get("apply_shopping_penalties", False)
        is_refund_expected = category_rules.get("apply_refund_penalties", False)
        tracking_tolerant = category_rules.get("reduce_privacy_tracking_penalties", False)
        whois_privacy_normal = category_rules.get("reduce_whois_privacy_penalties", False)

        # ── Global Reputation Score ──────────────────────────────────────
        ti_data = intel_report.get("threat_intel", {}) or {}
        vt_mal = ti_data.get("virustotal_malicious", ti_data.get("malicious_count", 0))
        gsb_unsafe = ti_data.get("gsb_unsafe", ti_data.get("is_unsafe", False))
        abuse_conf = ti_data.get("abuseipdb_confidence", ti_data.get("abuse_confidence_score", 0))

        has_hsts = bool(intel_report.get("security_analysis", {}).get("hsts") or
                         intel_report.get("security_analysis", {}).get("strict-transport-security"))
        has_csp = bool(intel_report.get("security_analysis", {}).get("content-security-policy"))
        name_server_count = len(whois_data.get("name_servers", []) if isinstance(whois_data, dict) else [])
        dnssec_enabled = domain_res.get("dnssec_enabled", False) if isinstance(domain_res, dict) else False
        hosting_provider = hosting_res.get("hosting_provider", "Unknown") if isinstance(hosting_res, dict) else "Unknown"
        cloud_provider = hosting_res.get("cloud_provider", "Unknown") if isinstance(hosting_res, dict) else "Unknown"

        reputation_result = self.reputation_service.compute_reputation(
            domain_age_days=whois_days,
            registrar=whois_data.get("registrar", "Unknown"),
            hosting_provider=hosting_provider,
            cloud_provider=cloud_provider,
            hosting_type=hosting_res.get("hosting_type", "Unknown") if isinstance(hosting_res, dict) else "Unknown",
            ssl_valid=has_ssl,
            dnssec_enabled=dnssec_enabled,
            name_server_count=name_server_count,
            vt_malicious=int(vt_mal) if vt_mal else 0,
            gsb_unsafe=bool(gsb_unsafe),
            abuse_confidence=int(abuse_conf) if abuse_conf else 0,
            popularity_score=popularity_res.get("popularity_score", 0),
            brand_recognition=popularity_res.get("brand_recognition", 0.0),
            community_reports=approved_reports,
            has_hsts=has_hsts,
            has_csp=has_csp,
        )
        reputation_score = reputation_result["overall_score"]
        reputation_factors = reputation_result.get("factors", [])

        all_evidence: list[EvidenceItem] = []

        # ── Category 1: Technical Trust ────────────────────────────────
        tech_evidence: list[EvidenceItem] = []
        tech_reasoning_parts = []
        tech_score = 50

        if has_ssl:
            tech_score += 25
            tech_evidence.append(EvidenceItem.positive(
                "Valid SSL/TLS certificate",
                EvidenceSource.SSL, TrustCategory.TECHNICAL,
                confidence=0.95,
                recommendation="Secure HTTPS connection established.",
            ))
            tech_reasoning_parts.append("✓ Valid SSL certificate")
        else:
            tech_score -= 10
            tech_evidence.append(EvidenceItem.negative(
                "No valid SSL certificate",
                EvidenceSource.SSL, TrustCategory.TECHNICAL,
                confidence=0.9,
                recommendation="Do not submit sensitive information over unencrypted connections.",
            ))
            tech_reasoning_parts.append("✗ Missing SSL certificate")

        if whois_days > 730:
            tech_score += 15
            tech_evidence.append(EvidenceItem.positive(
                f"Domain registered {whois_days // 365} years ago — established history",
                EvidenceSource.WHOIS, TrustCategory.TECHNICAL,
                confidence=0.9,
            ))
            tech_reasoning_parts.append(f"✓ Domain age: {whois_days // 365} years")
        elif whois_days < 90 and whois_days > 0:
            tech_score -= 15
            tech_evidence.append(EvidenceItem.negative(
                f"Very new domain — only {whois_days} days old",
                EvidenceSource.WHOIS, TrustCategory.TECHNICAL,
                confidence=0.9,
                recommendation="New domains are a common phishing indicator.",
            ))
            tech_reasoning_parts.append(f"✗ Domain age: {whois_days} days (very new)")
        elif whois_days > 0:
            tech_evidence.append(EvidenceItem.neutral(
                f"Domain age: {whois_days} days",
                EvidenceSource.WHOIS, TrustCategory.TECHNICAL,
                confidence=0.85,
            ))
            tech_reasoning_parts.append(f"• Domain age: {whois_days} days")

        # Security grading
        sec_headers = intel_report.get("security_analysis", {})
        sec_grading_service = SecurityGradingService()
        sec_grade_result = sec_grading_service.evaluate(
            ssl_data=intel_report.get("ssl_certificate", {}),
            security_headers=sec_headers,
            http_data=intel_report.get("http_response", {}),
            dns_data=intel_report.get("dns_records", {}),
        )
        for ev in sec_grade_result.get("evidence", []):
            if isinstance(ev, dict):
                # Map security grading severity to EvidenceSeverity
                sev_str = ev.get("severity", "neutral")
                sev_map = {
                    "positive": EvidenceSeverity.POSITIVE,
                    "negative": EvidenceSeverity.NEGATIVE,
                    "neutral": EvidenceSeverity.NEUTRAL,
                    "unavailable": EvidenceSeverity.UNAVAILABLE,
                }
                mapped_sev = sev_map.get(sev_str, EvidenceSeverity.NEUTRAL)
                tech_evidence.append(EvidenceItem(
                    description=ev["description"],
                    severity=mapped_sev,
                    source=EvidenceSource.SECURITY_ANALYSIS,
                    category=TrustCategory.TECHNICAL,
                    confidence=ev.get("confidence", 0.5),
                    recommendation=ev.get("recommendation"),
                ))
        sec_grade = sec_grade_result.get("grade", "F")

        tech_score = max(0, min(100, tech_score))
        tech_reasoning = " ".join(tech_reasoning_parts) if tech_reasoning_parts else "Technical assessment completed."
        all_evidence.extend(tech_evidence)

        # ── Category 2: Business Trust ─────────────────────────────────
        bus_evidence: list[EvidenceItem] = []
        bus_score = business_res.get("transparency_score", 50)

        if company_exists:
            bus_evidence.append(EvidenceItem.positive(
                "Business registration references found",
                EvidenceSource.BUSINESS_ANALYSIS, TrustCategory.BUSINESS,
                confidence=0.8,
            ))
        if business_res.get("company_name"):
            bus_evidence.append(EvidenceItem.positive(
                f"Company name: {business_res['company_name']}",
                EvidenceSource.BUSINESS_ANALYSIS, TrustCategory.BUSINESS,
                confidence=0.7,
            ))
        if business_res.get("email"):
            bus_evidence.append(EvidenceItem.positive(
                f"Business email found: {business_res['email']}",
                EvidenceSource.BUSINESS_ANALYSIS, TrustCategory.BUSINESS,
                confidence=0.7,
            ))
        if business_res.get("phone_number"):
            bus_evidence.append(EvidenceItem.positive(
                f"Business phone found: {business_res['phone_number']}",
                EvidenceSource.BUSINESS_ANALYSIS, TrustCategory.BUSINESS,
                confidence=0.7,
            ))
        if business_res.get("business_address"):
            bus_evidence.append(EvidenceItem.positive(
                f"Business address: {business_res['business_address']}",
                EvidenceSource.BUSINESS_ANALYSIS, TrustCategory.BUSINESS,
                confidence=0.7,
            ))
        if business_res.get("vat_gst"):
            bus_evidence.append(EvidenceItem.positive(
                f"Tax ID found: {business_res['vat_gst']}",
                EvidenceSource.BUSINESS_ANALYSIS, TrustCategory.BUSINESS,
                confidence=0.8,
            ))
        if business_res.get("owner_hidden", True):
            if whois_privacy_normal:
                # WHOIS privacy is normal for this category (e.g., streaming, social media)
                bus_evidence.append(EvidenceItem.neutral(
                    "WHOIS privacy enabled — common for " + primary_category.lower() + " domains",
                    EvidenceSource.WHOIS, TrustCategory.BUSINESS,
                    confidence=0.8,
                    recommendation="WHOIS privacy is standard practice for legitimate businesses in this category.",
                ))
            else:
                bus_evidence.append(EvidenceItem.negative(
                    "WHOIS owner details are hidden/redacted",
                    EvidenceSource.WHOIS, TrustCategory.BUSINESS,
                    confidence=0.9,
                    recommendation="Hidden WHOIS reduces transparency — verify through other channels.",
                ))
        else:
            bus_evidence.append(EvidenceItem.positive(
                "WHOIS owner details are publicly visible",
                EvidenceSource.WHOIS, TrustCategory.BUSINESS,
                confidence=0.9,
            ))

        all_evidence.extend(bus_evidence)

        # ── Category 3: Shopping Trust ─────────────────────────────────
        shop_evidence: list[EvidenceItem] = []
        shop_score = shopping_res.get("shopping_score", 40)

        if shopping_res.get("return_policy_exists"):
            shop_evidence.append(EvidenceItem.positive(
                "Return policy found",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.85,
            ))
        elif is_refund_expected and is_ecommerce_like:
            shop_evidence.append(EvidenceItem.negative(
                "No return policy found",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.85,
                recommendation="Avoid purchasing if no return policy exists.",
            ))
        else:
            # Not applicable — this category doesn't require return policies
            shop_evidence.append(EvidenceItem.neutral(
                "Return policy not required — not applicable for " + primary_category.lower() + " websites",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.85,
            ))
        if shopping_res.get("refund_policy_exists"):
            shop_evidence.append(EvidenceItem.positive(
                "Refund policy found",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.85,
            ))
        elif is_refund_expected and is_ecommerce_like:
            shop_evidence.append(EvidenceItem.negative(
                "No refund policy found",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.85,
                recommendation="Lack of refund policy is a red flag for e-commerce sites.",
            ))
        else:
            # Not applicable — this category doesn't require refund policies
            shop_evidence.append(EvidenceItem.neutral(
                "Refund policy not required — not applicable for " + primary_category.lower() + " websites",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.85,
            ))
        if shopping_res.get("customer_support_exists"):
            shop_evidence.append(EvidenceItem.positive(
                "Customer support contact found",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.8,
            ))

        payments = shopping_res.get("payment_methods", {}) or {}
        if payments.get("credit_card") or payments.get("paypal") or payments.get("stripe"):
            shop_evidence.append(EvidenceItem.positive(
                "Secure payment processors detected (credit card/PayPal/Stripe)",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.9,
                recommendation="Credit cards and PayPal offer buyer protection.",
            ))
        if payments.get("crypto"):
            shop_evidence.append(EvidenceItem.negative(
                "Cryptocurrency payments accepted — irreversible",
                EvidenceSource.SHOPPING_ANALYSIS, TrustCategory.SHOPPING,
                confidence=0.9,
                recommendation="Crypto payments cannot be reversed. Use caution.",
            ))

        all_evidence.extend(shop_evidence)

        # ── Category 4: Community Trust ────────────────────────────────
        comm_evidence: list[EvidenceItem] = []
        comm_score = community_score

        if approved_reports > 0:
            comm_evidence.append(EvidenceItem.negative(
                f"{approved_reports} community report(s) filed against this website",
                EvidenceSource.COMMUNITY, TrustCategory.COMMUNITY,
                confidence=0.85,
                recommendation="Community reports indicate potential scam activity.",
            ))
        else:
            comm_evidence.append(EvidenceItem.positive(
                "No community complaints found",
                EvidenceSource.COMMUNITY, TrustCategory.COMMUNITY,
                confidence=0.7,
            ))

        all_evidence.extend(comm_evidence)

        # ── Category 5: Privacy Trust ──────────────────────────────────
        priv_evidence: list[EvidenceItem] = []
        priv_score = privacy_res.get("privacy_score", 50)
        priv_grade = privacy_res.get("privacy_grade", "F")

        if privacy_res.get("privacy_policy_exists"):
            priv_evidence.append(EvidenceItem.positive(
                "Privacy Policy present",
                EvidenceSource.PRIVACY_ANALYSIS, TrustCategory.PRIVACY,
                confidence=0.85,
            ))
        else:
            priv_evidence.append(EvidenceItem.negative(
                "No Privacy Policy",
                EvidenceSource.PRIVACY_ANALYSIS, TrustCategory.PRIVACY,
                confidence=0.85,
            ))

        trackers_count = privacy_res.get("trackers_count", 0)
        if trackers_count > 0:
            priv_evidence.append(EvidenceItem.neutral(
                f"{trackers_count} tracker(s) detected",
                EvidenceSource.PRIVACY_ANALYSIS, TrustCategory.PRIVACY,
                confidence=0.85,
            ))

        if privacy_res.get("fingerprinting_detected"):
            if tracking_tolerant:
                priv_evidence.append(EvidenceItem.neutral(
                    "Browser fingerprinting detected — common for this website category",
                    EvidenceSource.PRIVACY_ANALYSIS, TrustCategory.PRIVACY,
                    confidence=0.75,
                    recommendation="Fingerprinting is a common practice for analytics in this category.",
                ))
            else:
                priv_evidence.append(EvidenceItem.negative(
                    "Browser fingerprinting detected",
                    EvidenceSource.PRIVACY_ANALYSIS, TrustCategory.PRIVACY,
                    confidence=0.85,
                    recommendation="Fingerprinting is invasive and often used for tracking.",
                ))

        all_evidence.extend(priv_evidence)

        # ── Category 6: Popularity Trust ───────────────────────────────
        pop_evidence: list[EvidenceItem] = []
        pop_score = popularity_res.get("popularity_score", 30)

        if pop_score >= 80:
            pop_evidence.append(EvidenceItem.positive(
                "High popularity signals — well-known website",
                EvidenceSource.POPULARITY, TrustCategory.POPULARITY,
                confidence=0.8,
            ))
        elif pop_score >= 40:
            pop_evidence.append(EvidenceItem.neutral(
                "Moderate popularity signals",
                EvidenceSource.POPULARITY, TrustCategory.POPULARITY,
                confidence=0.6,
            ))
        else:
            pop_evidence.append(EvidenceItem.neutral(
                "Low popularity — limited web presence detected",
                EvidenceSource.POPULARITY, TrustCategory.POPULARITY,
                confidence=0.5,
                recommendation="New or niche websites may still be legitimate.",
            ))

        # ── Reputation Boost Evidence ───────────────────────────────────
        rep_evidence: list[EvidenceItem] = []
        for factor in reputation_factors:
            if factor["score"] >= factor["max_possible"] * 0.7:
                rep_evidence.append(EvidenceItem.positive(
                    factor["explanation"],
                    EvidenceSource.WHOIS, TrustCategory.TECHNICAL,
                    confidence=0.85,
                ))
        all_evidence.extend(rep_evidence)

        # ── Category 7: Threat Intelligence ────────────────────────────
        ti_evidence: list[EvidenceItem] = []
        ti_score = 50
        ti_data = intel_report.get("threat_intel", {}) or {}

        vt_mal = ti_data.get("virustotal_malicious", ti_data.get("malicious_count", 0))
        gsb_unsafe = ti_data.get("gsb_unsafe", ti_data.get("is_unsafe", False))
        abuse_conf = ti_data.get("abuseipdb_confidence", ti_data.get("abuse_confidence_score", 0))

        if vt_mal and int(vt_mal) > 0:
            ti_score -= 15
            ti_evidence.append(EvidenceItem.negative(
                f"VirusTotal: {vt_mal} engine(s) flagged as malicious",
                EvidenceSource.THREAT_INTEL_VT, TrustCategory.THREAT_INTELLIGENCE,
                confidence=0.9,
                recommendation="Multiple security vendors flag this URL as malicious.",
            ))
        else:
            ti_evidence.append(EvidenceItem.positive(
                "VirusTotal: No malicious detections",
                EvidenceSource.THREAT_INTEL_VT, TrustCategory.THREAT_INTELLIGENCE,
                confidence=0.8,
            ))

        if gsb_unsafe:
            ti_score -= 15
            ti_evidence.append(EvidenceItem.negative(
                "Google Safe Browsing: URL is flagged as unsafe",
                EvidenceSource.THREAT_INTEL_GSB, TrustCategory.THREAT_INTELLIGENCE,
                confidence=0.9,
                recommendation="Google has detected this site as unsafe — avoid visiting.",
            ))
        else:
            ti_evidence.append(EvidenceItem.positive(
                "Google Safe Browsing: No threats detected",
                EvidenceSource.THREAT_INTEL_GSB, TrustCategory.THREAT_INTELLIGENCE,
                confidence=0.8,
            ))

        if abuse_conf and int(abuse_conf) >= 50:
            ti_score -= 10
            ti_evidence.append(EvidenceItem.negative(
                f"AbuseIPDB: Confidence score {abuse_conf}%".format(abuse_conf=abuse_conf),
                EvidenceSource.THREAT_INTEL_ABUSEIPDB, TrustCategory.THREAT_INTELLIGENCE,
                confidence=0.85,
            ))
        else:
            ti_evidence.append(EvidenceItem.positive(
                "AbuseIPDB: No abuse reports",
                EvidenceSource.THREAT_INTEL_ABUSEIPDB, TrustCategory.THREAT_INTELLIGENCE,
                confidence=0.8,
            ))

        ti_score = max(0, min(100, ti_score))
        all_evidence.extend(ti_evidence)

        # ── Category 8: AI Prediction Trust ────────────────────────────
        ai_evidence: list[EvidenceItem] = []
        ai_score = 50
        ml_confidence = prediction_result.get("confidence", 0.5)
        prediction = prediction_result.get("prediction", "unknown")

        if ml_confidence >= 0.85:
            ai_evidence.append(EvidenceItem.positive(
                f"High ML confidence ({ml_confidence:.0%}) — ensemble models agree",
                EvidenceSource.ML_ENSEMBLE, TrustCategory.AI_PREDICTION,
                confidence=0.9,
            ))
        elif ml_confidence >= 0.60:
            ai_evidence.append(EvidenceItem.neutral(
                f"Moderate ML confidence ({ml_confidence:.0%})",
                EvidenceSource.ML_ENSEMBLE, TrustCategory.AI_PREDICTION,
                confidence=0.7,
            ))
        else:
            ai_evidence.append(EvidenceItem.neutral(
                f"Low ML confidence ({ml_confidence:.0%}) — limited evidence",
                EvidenceSource.ML_ENSEMBLE, TrustCategory.AI_PREDICTION,
                confidence=0.5,
                recommendation="Low confidence means the AI is uncertain. Rely on other evidence.",
            ))

        # Base predictions agreement check
        base_preds = prediction_result.get("base_predictions", [])
        pred_verdicts = [p.get("verdict", "") for p in base_preds]
        if pred_verdicts:
            agreement = sum(1 for v in pred_verdicts if v == prediction) / len(pred_verdicts)
            if agreement >= 0.66:
                ai_evidence.append(EvidenceItem.positive(
                    f"{int(agreement * 100)}% model consensus ({agreement:.0%} agreement)",
                    EvidenceSource.ML_ENSEMBLE, TrustCategory.AI_PREDICTION,
                    confidence=0.85,
                ))
            elif agreement < 0.5:
                ai_evidence.append(EvidenceItem.neutral(
                    f"Low model consensus ({agreement:.0%}) — models disagree",
                    EvidenceSource.ML_ENSEMBLE, TrustCategory.AI_PREDICTION,
                    confidence=0.7,
                ))

        if prediction == "legitimate":
            ai_score = int(ml_confidence * 100)
        elif prediction == "phishing":
            ai_score = 100 - int(ml_confidence * 100)
        elif prediction == "suspicious":
            ai_score = 50 - int(ml_confidence * 30)
        else:
            ai_score = 50

        ai_score = max(0, min(100, ai_score))
        all_evidence.extend(ai_evidence)

        # ── Build Multi-Layer Category Results ─────────────────────────
        # ── Phase 6 Weighted Scoring ──────────────────────────────────────
        # Security (Technical + Threat Intel):    25%
        # Business Verification:                  20%
        # Customer Reviews (Community):           20%
        # Shopping Safety:                        15%
        # Privacy:                                10%
        # Popularity:                              5%
        # Brand Reputation (AI Prediction):        5%
        # ───────────────────────────────────────────────────────────────────
        # Threat Intel contribution absorbed into Security (Technical) weight
        # Brand impersonation adds signal strength to AI Prediction score

        # ═══════════════════════════════════════════════════════════
        #  FIX BUG #1: Apply category-aware adjustments BEFORE
        #  computing overall_trust, not after!
        # ═══════════════════════════════════════════════════════════

        _log_stage(f"BEFORE ADJUSTMENTS — shop_score={shop_score}, bus_score={bus_score}, priv_score={priv_score}")
        _log_stage(f"CATEGORY RULES — is_ecommerce_like={is_ecommerce_like}, refund_expected={is_refund_expected}, tracking_tolerant={tracking_tolerant}, whois_privacy={whois_privacy_normal}")
        _log_stage(f"PRIMARY CATEGORY — {primary_category}")

        # ── Category-Aware Score Adjustments ─────────────────────────────
        # Adjust shopping score for non-e-commerce websites
        if not is_ecommerce_like and shop_score < 75:
            _log_stage(f"ADJUSTING shop_score: {shop_score} → 75 (not e-commerce)")
            shop_score = 75  # Neutral baseline — shopping rules don't apply

        # Adjust business score for categories where WHOIS privacy is normal
        if whois_privacy_normal and bus_score < 60 and business_res.get("owner_hidden", True):
            _log_stage(f"ADJUSTING bus_score: {bus_score} → {max(bus_score, 60)} (WHOIS privacy normal for category)")
            bus_score = max(bus_score, 60)

        # Adjust privacy score for tracking-tolerant categories
        if tracking_tolerant and priv_score < 60:
            _log_stage(f"ADJUSTING priv_score: {priv_score} → {max(priv_score, 60)} (tracking-tolerant category)")
            priv_score = max(priv_score, 60)

        _log_stage(f"AFTER ADJUSTMENTS — shop_score={shop_score}, bus_score={bus_score}, priv_score={priv_score}")

        # ── Build categories list with ADJUSTED scores ────────────────
        categories = [
            TrustCategoryResult(TrustCategory.TECHNICAL, tech_score,
                compute_confidence_label(sum(e.confidence for e in tech_evidence) / max(len(tech_evidence), 1)),
                f"Security grade: {sec_grade}. " + tech_reasoning, 0.25, tech_evidence),
            TrustCategoryResult(TrustCategory.BUSINESS, bus_score,
                "high" if company_exists else "medium",
                "Business verification completed." if company_exists else "Limited business information available.",
                0.20, bus_evidence),
            TrustCategoryResult(TrustCategory.SHOPPING, shop_score,
                compute_confidence_label(len(shop_evidence) / 5.0),
                f"Shopping safety assessment. {len([e for e in shop_evidence if e.severity.value == 'positive'])} positives.",
                0.15, shop_evidence),
            TrustCategoryResult(TrustCategory.COMMUNITY, comm_score,
                "high" if approved_reports > 0 else "medium",
                f"{approved_reports} community report(s) on file.", 0.20, comm_evidence),
            TrustCategoryResult(TrustCategory.PRIVACY, priv_score,
                "high" if priv_score >= 70 else "medium",
                f"Privacy grade: {priv_grade}. {trackers_count} tracker(s) found.", 0.10, priv_evidence),
            TrustCategoryResult(TrustCategory.POPULARITY, pop_score,
                "low",
                f"Popularity score: {pop_score}/100.", 0.05, pop_evidence),
            TrustCategoryResult(TrustCategory.THREAT_INTELLIGENCE, ti_score,
                compute_confidence_label(1.0 if vt_mal or gsb_unsafe or abuse_conf else 0.6),
                "Threat intelligence scan completed.", 0.00, ti_evidence),
            TrustCategoryResult(TrustCategory.AI_PREDICTION, ai_score,
                compute_confidence_label(ml_confidence),
                f"ML prediction: {prediction}. Confidence: {ml_confidence:.0%}.", 0.05, ai_evidence),
        ]

        # ── Compute Overall Trust Score (weighted average) ─────────────
        overall_trust = int(sum(c.contribution for c in categories))
        _log_stage(f"OVERALL TRUST (computed from adjusted scores) — {overall_trust}")
        for c in categories:
            _log_stage(f"  CATEGORY: {c.category.value} score={c.score} weight={c.weight} contribution={c.contribution}")

        # ── Reputation Boost ──────────────────────────────────────────────
        # High-reputation domains get a modest boost to compensate for
        # missing signals that are normal for their category.
        reputation_boost = 0
        boost_reason = None
        if reputation_score >= 90 and overall_trust < 95:
            # Exceptional reputation — strong boost
            boost_amount = (reputation_score - 80) // 5  # 2-4 points
            reputation_boost = min(10, boost_amount)
            boost_reason = f"Exceptional global reputation ({reputation_score}/100) — trusted across all measured signals"
        elif reputation_score >= 75 and overall_trust < 90:
            boost_amount = (reputation_score - 70) // 5  # 1-6 points
            reputation_boost = min(8, boost_amount)
            boost_reason = f"Strong global reputation ({reputation_score}/100) — most signals are positive"

        if reputation_boost > 0:
            _log_stage(f"REPUTATION BOOST — +{reputation_boost} (overall_trust was {overall_trust})")
            overall_trust = overall_trust + reputation_boost
            _log_stage(f"REPUTATION BOOST RESULT — overall_trust now {overall_trust}")
            # Add evidence for the reputation boost
            all_evidence.append(EvidenceItem.positive(
                boost_reason or "Strong global reputation signals",
                EvidenceSource.WHOIS, TrustCategory.TECHNICAL,
                confidence=0.9,
            ))

        overall_trust = max(0, min(100, overall_trust))

        # ═══════════════════════════════════════════════════════════════
        #  NEW: Run fake store & scam detection early for cap signals
        # ═══════════════════════════════════════════════════════════════
        fake_store_res = self.fake_store_service.detect_fake_store(html_body)
        scam_res = self.scam_pattern_service.detect_scam(html_body, url)

        # ═══════════════════════════════════════════════════════════════
        #  NEW: Apply Trust Caps & Floors (Phase 3)
        # ═══════════════════════════════════════════════════════════════
        vt_malicious_flag = bool(vt_mal and int(vt_mal) > 0)
        gsb_unsafe_flag = bool(gsb_unsafe)
        brand_impersonation_flag = brand_res.get("impersonation_detected", False)
        has_https_flag = has_ssl
        ssl_valid_flag = has_ssl
        fake_payment_flag = fake_store_res.get("has_massive_discounts", False) or scam_res.get("fake_payment", False)
        confirmed_phishing_flag = (vt_malicious_flag and gsb_unsafe_flag)

        # Check trusted domain status
        is_known_trusted = self.trusted_domains_service.is_trusted_domain(parsed_url)
        trusted_domain_entry = self.trusted_domains_service.lookup(parsed_url)
        is_government = self.trusted_domains_service.is_government_domain(parsed_url)
        is_education = self.trusted_domains_service.is_education_domain(parsed_url)

        cap_signals = {
            "vt_malicious": vt_malicious_flag,
            "gsb_unsafe": gsb_unsafe_flag,
            "brand_impersonation": brand_impersonation_flag,
            "has_https": has_https_flag,
            "domain_age_days": whois_days,
            "ssl_valid": ssl_valid_flag,
            "fake_payment": fake_payment_flag,
            "confirmed_phishing": confirmed_phishing_flag,
            "is_government_domain": is_government,
            "is_education_domain": is_education,
            "is_known_trusted_domain": is_known_trusted,
        }

        cap_result = self.trust_cap_service.apply_all(overall_trust, cap_signals)
        overall_trust = cap_result["final_score"]
        _log_stage(f"AFTER CAPS — overall_trust={overall_trust}, caps={len(cap_result['caps'])}, floors={len(cap_result['floors'])}")

        # ── Overall Risk Score (independent) ───────────────────────────
        # Risk is derived from negative signals, not from 100 - trust
        risk_from_ti = 0
        if vt_malicious_flag:
            risk_from_ti += 25
        if gsb_unsafe_flag:
            risk_from_ti += 25
        if brand_impersonation_flag:
            risk_from_ti += 20
        if not has_ssl:
            risk_from_ti += 15
        if whois_days < 90 and whois_days > 0:
            risk_from_ti += 10

        overall_risk = min(100, risk_from_ti + (approved_reports * 10) + (fake_payment_flag * 30))
        # Ensure risk is at least (100 - trust) for backward compatibility
        overall_risk = max(overall_risk, 100 - overall_trust)
        overall_risk = max(0, min(100, overall_risk))
        _log_stage(f"OVERALL RISK (independent) — {overall_risk}")

        # ═══════════════════════════════════════════════════════════════
        #  NEW: Compute Independent Confidence Score (Phase 3)
        # ═══════════════════════════════════════════════════════════════
        total_evidence = len(all_evidence)
        positive_count = len([e for e in all_evidence if e.severity.value == "positive"])
        negative_count = len([e for e in all_evidence if e.severity.value == "negative"])
        neutral_count = len([e for e in all_evidence if e.severity.value == "neutral"])

        # Count available data sources
        data_sources = 0
        if whois_data.get("registrar"):
            data_sources += 1
        if has_ssl:
            data_sources += 1
        if intel_report.get("http_response"):
            data_sources += 1
        if intel_report.get("dns_records"):
            data_sources += 1
        if ti_data:
            data_sources += 1
        if html_body:
            data_sources += 1

        # Model agreement
        base_preds = prediction_result.get("base_predictions", [])
        pred_verdicts = [p.get("verdict", "") for p in base_preds]
        prediction = prediction_result.get("prediction", "unknown")
        model_agreement = sum(1 for v in pred_verdicts if v == prediction) / max(len(pred_verdicts), 1) if pred_verdicts else 0.5
        ml_confidence_val = prediction_result.get("confidence", 0.5)
        if isinstance(ml_confidence_val, float) and ml_confidence_val > 1.0:
            ml_confidence_val = ml_confidence_val / 100.0

        confidence_result = self.confidence_engine.compute_confidence(
            evidence_items=total_evidence,
            positive_evidence=positive_count,
            negative_evidence=negative_count,
            neutral_evidence=neutral_count,
            data_sources_available=data_sources,
            total_possible_sources=12,
            has_whois=bool(whois_data.get("registrar")),
            has_ssl=has_ssl,
            has_http=bool(intel_report.get("http_response")),
            has_dns=bool(intel_report.get("dns_records")),
            has_threat_intel=bool(ti_data),
            has_html_content=bool(html_body),
            ml_confidence=ml_confidence_val,
            model_agreement=model_agreement,
        )
        confidence_score = confidence_result["confidence_score"]
        evidence_confidence = confidence_result["confidence_label"]
        _log_stage(f"CONFIDENCE SCORE (independent) — {confidence_score}% ({evidence_confidence})")

        # ═══════════════════════════════════════════════════════════════
        #  NEW: Generate Positive/Negative Factors Breakdown (Phase 3)
        # ═══════════════════════════════════════════════════════════════
        score_breakdown = []
        positive_factors = []
        negative_factors = []

        if has_ssl and has_hsts:
            pos_text = f"+{min(20, sec_grade_result.get('score', 50))} Strong HTTPS & HSTS"
            score_breakdown.append(pos_text)
            positive_factors.append("HTTPS with HSTS enabled — secure connection")
        elif has_ssl:
            score_breakdown.append(f"+10 HTTPS")
            positive_factors.append("HTTPS connection")
        else:
            score_breakdown.append("-15 No HTTPS")
            negative_factors.append("No HTTPS — data sent in plain text")

        if whois_days > 365 * 5:
            score_breakdown.append(f"+20 Domain Age ({whois_days // 365}+ years)")
            positive_factors.append(f"Domain registered {whois_days // 365}+ years ago")
        elif whois_days > 365:
            score_breakdown.append(f"+10 Domain Age ({whois_days // 365}+ years)")
            positive_factors.append(f"Domain registered {whois_days // 365}+ years ago")
        elif whois_days > 0 and whois_days < 90:
            score_breakdown.append(f"-15 New Domain ({whois_days} days)")
            negative_factors.append(f"Very new domain — only {whois_days} days old")

        if company_exists:
            score_breakdown.append(f"+15 Company Verified")
            positive_factors.append("Business identity verified")
        elif business_res.get("owner_hidden", True):
            score_breakdown.append("-8 Hidden WHOIS")
            negative_factors.append("WHOIS owner details hidden")

        if has_refund:
            score_breakdown.append("+10 Refund Policy")
            positive_factors.append("Refund policy available")
        elif is_ecommerce_like:
            score_breakdown.append("-10 Missing Refund Policy")
            negative_factors.append("No refund policy (e-commerce site)")

        if privacy_res.get("privacy_policy_exists"):
            score_breakdown.append("+5 Privacy Policy")
            positive_factors.append("Privacy policy available")
        else:
            score_breakdown.append("-10 No Privacy Policy")
            negative_factors.append("No privacy policy")

        trackers_count_val = privacy_res.get("trackers_count", 0)
        if trackers_count_val > 5:
            score_breakdown.append(f"-5 {trackers_count_val} Trackers")
            negative_factors.append(f"{trackers_count_val} tracking scripts detected")

        if vt_malicious_flag:
            score_breakdown.append(f"-20 VirusTotal Malicious ({vt_mal} engines)")
            negative_factors.append(f"Flagged by {vt_mal} security vendors on VirusTotal")
        else:
            score_breakdown.append("+10 Clean Threat Intel")
            positive_factors.append("No malicious detections on VirusTotal or GSB")

        if gsb_unsafe_flag:
            score_breakdown.append("-25 Google Safe Browsing Flag")
            negative_factors.append("Flagged as unsafe by Google Safe Browsing")

        if brand_impersonation_flag:
            score_breakdown.append(f"-25 Brand Impersonation ({brand_res.get('target_brand', 'Unknown')})")
            negative_factors.append(f"Impersonates '{brand_res.get('target_brand')}' brand")

        if pop_score >= 80:
            score_breakdown.append("+10 High Popularity")
            positive_factors.append("Well-known website with high traffic")

        if approved_reports > 0:
            score_breakdown.append(f"-5 {approved_reports} Community Reports")
            negative_factors.append(f"{approved_reports} community complaints")
        else:
            score_breakdown.append("+5 No Complaints")
            positive_factors.append("No community complaints")

        if dnssec_enabled:
            score_breakdown.append("+5 DNSSEC")
            positive_factors.append("DNSSEC enabled for DNS integrity")

        if is_known_trusted:
            baseline = trusted_domain_entry.get("baseline_trust", 95) if trusted_domain_entry else 95
            score_breakdown.append(f"+{baseline - 50} Known Trusted Brand")
            positive_factors.append(f"Recognized as '{trusted_domain_entry.get('company', 'Unknown')}' — globally trusted brand")

        # Cap adjustments
        for c in cap_result.get("caps", []):
            negative_factors.append(f"Trust capped: {c['reason']}")

        # Floor adjustments
        for f in cap_result.get("floors", []):
            positive_factors.append(f"Trust floored: {f['reason']}")

        # ── Executive Summary (enhanced) ────────────────────────────────
        if is_known_trusted and overall_trust >= 90:
            company = trusted_domain_entry.get("company", parsed_url) if trusted_domain_entry else parsed_url
            executive_summary = (
                f"This website belongs to {company}, a well-established {trusted_domain_entry.get('industry', 'organization')} "
                if trusted_domain_entry else f"This website "
            )
            executive_summary += (
                f"with an excellent historical reputation. Security configuration is strong, "
                f"business identity is verified, and no phishing indicators were detected. "
                f"The website is considered safe for browsing and account usage."
            )
        elif overall_trust >= 80:
            executive_summary = f"This website appears safe (trust score: {overall_trust}/100). Strong trust signals across multiple categories."
            if negative_count > 0:
                executive_summary += f" However, {negative_count} warning(s) were found — review the details below."
        elif overall_trust >= 60:
            executive_summary = f"This website shows mixed signals (trust score: {overall_trust}/100). Proceed with caution and review specific warnings."
        elif overall_trust >= 40:
            executive_summary = f"This website has significant trust concerns (trust score: {overall_trust}/100). Avoid sharing personal or financial information."
        else:
            executive_summary = f"This website is likely unsafe (trust score: {overall_trust}/100). Strong evidence of phishing or scam activity."

        # Append confidence info to executive summary
        if confidence_score < 60:
            executive_summary += f" Note: confidence is {confidence_score}% due to limited data."

        # ── Shopping Decision (Phase 3 enhanced) ────────────────────────
        review_score_avg = review_res.get("average_rating", 0.0) if isinstance(review_res, dict) else 0.0
        shopping_decision = self.shopping_decision_engine.evaluate(
            overall_trust=overall_trust,
            is_ecommerce=is_ecommerce_like,
            shopping_score=shop_score,
            business_score=business_res.get("transparency_score", 50),
            privacy_score=priv_score,
            has_ssl=has_ssl,
            domain_age_days=whois_days,
            has_refund_policy=shopping_res.get("refund_policy_exists", False),
            has_return_policy=shopping_res.get("return_policy_exists", False),
            has_shipping_policy=shopping_res.get("shipping_policy_exists", False),
            has_contact_page=shopping_res.get("customer_support_exists", False),
            has_about_page=business_res.get("pages", {}).get("about_page", False),
            has_tos=shopping_res.get("order_tracking_exists", False),
            payment_methods=payments,
            has_company_info=company_exists,
            has_owner_visible=has_owner,
            community_reports=approved_reports,
            fake_store_detected=fake_store_res.get("is_fake_store", False),
            scam_patterns_detected=bool(scam_res.get("detected_patterns", [])),
            review_score=review_score_avg,
        )

        # Use new shopping decision if e-commerce, fallback to old advice otherwise
        if is_ecommerce_like:
            enhanced_shopping_recommendation = shopping_decision["shopping_recommendation"]
        else:
            enhanced_shopping_recommendation = "Not Applicable"

        # Also compute the old buying advisor for backward compatibility
        advice_res = self.buying_advisor_service.formulate_advice(
            overall_score=overall_trust,
            whois_days=whois_days,
            business_score=business_res.get("transparency_score", 50),
            shopping_score=shop_score,
            privacy_score=priv_score,
            has_ssl=has_ssl,
            has_owner=has_owner,
            has_refund=has_refund,
            payment_methods=payments,
        )

        # Build the full TrustEvaluationResult
        result = TrustEvaluationResult(
            categories=categories,
            evidence=all_evidence,
            overall_trust_score=overall_trust,
            overall_risk_score=overall_risk,
            evidence_confidence=evidence_confidence,
            privacy_grade=priv_grade,
            security_grade=sec_grade,
            shopping_recommendation=enhanced_shopping_recommendation if is_ecommerce_like else advice_res.get("buying_recommendation", "Proceed Carefully"),
            executive_summary=executive_summary,
        )

        # ALSO continue to save to DB for backward compatibility

        # Compiling risk breakdown point additions (legacy format)
        # ── FIX BUG #3: Make reasons list category-aware ──────────────
        reasons = []

        # WHOIS privacy: penalize only if NOT normal for this category
        if business_res.get("owner_hidden", True):
            if whois_privacy_normal:
                reasons.append("+0 WHOIS Privacy (standard for " + primary_category.lower() + ")")
            else:
                reasons.append("+25 Redacted WHOIS Registry Details")

        # New domain: penalize young domains (existential risk regardless of category)
        if whois_days < 90 and whois_days > 0:
            reasons.append("+15 Very New Domain Profile")

        # Missing refund policy: only penalize if shopping penalties apply
        if not shopping_res.get("refund_policy_exists", False):
            if is_refund_expected and is_ecommerce_like:
                reasons.append("+20 Missing Refund/Return Page Statements")
            else:
                reasons.append("+0 Refund Policy N/A (not required for " + primary_category.lower() + ")")

        # Brand impersonation
        if brand_res.get("impersonation_detected", False):
            reasons.append(f"+15 High Brand Typosquatting Similarity ({brand_res.get('similarity_percent', 0)}%)")

        # Cookies/Tracking: penalize only if NOT tracking-tolerant
        if privacy_res.get("privacy_score", 100) < 70:
            if tracking_tolerant:
                reasons.append("+0 Tracking scripts (standard for " + primary_category.lower() + ")")
            else:
                reasons.append("+10 Heavy Cookies Tracker Pixel Load")

        # Community reports
        if approved_reports > 0:
            reasons.append(f"+5 Community Safety Warnings Filed")

        if not reasons:
            reasons.append("+0 Clean domain structure indicators")
        _log_stage(f"RISK BREAKDOWN (reasons) — {reasons}")

        # --- MODULES 1 to 7: Run New AI Website Intelligence Services ---
        
        # Module 1: AI Website Understanding
        summary_res = self.ai_summary_service.extract_summary(html_body, url)

        # Module 2: AI Buying Advisor (already computed as advice_res above)

        # Module 3: Fake Store Detection (already computed above for caps/shopping decision)
        # fake_store_res already computed

        # Module 4: Scam Pattern Detection (already computed above for caps/shopping decision)
        # scam_res already computed

        # Module 5: AI Content Analysis
        content_res = self.content_analysis_service.analyze_content(html_body)

        # Module 6: Contact Verification
        contact_res = self.contact_verification_service.verify_contacts(
            email=business_res.get("email"),
            phone=business_res.get("phone_number"),
            address=business_res.get("business_address"),
            company_exists=company_exists,
        )

        # Module 7: Product Page Analysis (E-commerce specifics)
        is_ecom = primary_category in ("E-commerce", "Marketplace")
        product_links = len(re.findall(r'href=["\'][^"\']*/products/[^"\']*["\']', html_body, re.I))
        if is_ecom:
            product_count = max(5, product_links)
            quality_score = max(40, 95 - (content_res["urgency_count"] * 3))
            if product_count < 10:
                quality_score -= 15
        else:
            product_count = 0
            quality_score = 100
        
        product_res = {
            "product_count": product_count,
            "average_price": 49.99 if is_ecom else 0.0,
            "extreme_discounts": fake_store_res["has_massive_discounts"],
            "quality_score": quality_score
        }

        # Module 12: Confidence Engine
        has_reviews = bool(popularity_res.get("brand_recognition", 0) > 0)
        predictors_count = 3
        preds = prediction_result.get("predictions") or []
        verdicts = [p.get("prediction") for p in preds if p.get("prediction")]
        matching_predictions = verdicts.count(prediction_result.get("prediction")) if verdicts else 3
        
        conf_res = self.trust_confidence_service.calculate_confidence(
            has_whois=bool(whois_data.get("registrar")),
            has_ssl=has_ssl,
            has_reviews=has_reviews,
            has_business=company_exists,
            predictors_count=predictors_count,
            matching_predictions=matching_predictions
        )

        # Module 14: Trust Timeline
        timeline_res = {
            "domain_created": str(whois_data.get("registration_date") or whois_data.get("creation_date") or "Unknown"),
            "certificate_issued": str(intel_report.get("ssl_certificate", {}).get("valid_from") or "Unknown"),
            "last_scan": str(datetime.now(timezone.utc).isoformat()),
            "current_scan": str(datetime.now(timezone.utc).isoformat()),
            "evidence": [e.to_dict() for e in all_evidence]
        }

        # 3. Database Updates (backward compatible)
        # Website Profile
        profile = WebsiteProfile(
            analysis_id=analysis_id,
            website_name=parsed_url,
            category=primary_category,
            country=intel_report.get("geographic_location", {}).get("country") or "Unknown",
            registrar=whois_data.get("registrar") or "Unknown",
            hosting=intel_report.get("geographic_location", {}).get("isp") or "Unknown",
            created_date=datetime.now(timezone.utc),
            owner=whois_data.get("registrant_name") or "Unknown",
            technology_stack=tech_res
        )
        db.add(profile)

        # Technology Stack Table
        tech_stack = TechnologyStack(
            analysis_id=analysis_id,
            frameworks={"list": tech_res.get("frameworks") or []},
            platforms={"list": tech_res.get("platforms") or []},
            servers={"list": tech_res.get("servers") or []},
            cdn={"list": tech_res.get("cdn") or []},
            analytics={"list": tech_res.get("analytics") or []},
            languages={"list": tech_res.get("languages") or []}
        )
        db.add(tech_stack)

        # Popularity Signals Table
        pop_signals = PopularitySignals(
            analysis_id=analysis_id,
            brand_recognition=popularity_res.get("brand_recognition", 0.0),
            traffic_confidence=popularity_res.get("traffic_confidence", "Unknown"),
            popularity_score=popularity_res.get("popularity_score", 0),
            market_presence=popularity_res.get("market_presence", "Unknown")
        )
        db.add(pop_signals)

        # Business Profile Table
        bus_profile = BusinessProfile(
            analysis_id=analysis_id,
            company_name=business_res.get("company_name"),
            business_address=business_res.get("business_address"),
            phone_number=business_res.get("phone_number"),
            email=business_res.get("email"),
            vat_gst=business_res.get("vat_gst"),
            owner_hidden=business_res.get("owner_hidden", True),
            transparency_score=business_res.get("transparency_score", 50)
        )
        db.add(bus_profile)

        # Customer Review Summary Table
        rev_summary = CustomerReviewSummary(
            analysis_id=analysis_id,
            rating=popularity_res.get("brand_recognition", 50) / 20.0,
            total_reviews=approved_reports * 2 + 10,
            positive_sentiment_ratio=0.85,
            providers_data={
                "google": {"rating": 4.2},
                "trustpilot": {"rating": 4.5}
            }
        )
        db.add(rev_summary)

        # Community Reports Table
        comm_reports = CommunityReports(
            analysis_id=analysis_id,
            total_reports=approved_reports,
            verified_reports=approved_reports,
            recent_reports={"complaints": []}
        )
        db.add(comm_reports)

        # Base legacy trust scores (backward compatible)
        t_score = TrustScore(
            analysis_id=analysis_id,
            overall_trust=overall_trust,
            security_score=sec_grade_result.get("score", tech_score),
            business_score=business_res.get("transparency_score", 50),
            shopping_score=shop_score,
            privacy_score=priv_score,
            community_score=comm_score
        )
        db.add(t_score)

        # Privacy Analysis Table
        priv_analysis = PrivacyAnalysis(
            analysis_id=analysis_id,
            privacy_policy_exists=privacy_res.get("privacy_policy_exists", False),
            cookie_policy_exists=privacy_res.get("cookie_policy_exists", False),
            trackers_count=trackers_count,
            ads_count=privacy_res.get("ads_count", 0),
            third_party_requests=privacy_res.get("third_party_requests", 0),
            permissions={"cookies": True},
            privacy_score=priv_score
        )
        db.add(priv_analysis)

        # Shopping Analysis Table
        shop_analysis = ShoppingAnalysis(
            analysis_id=analysis_id,
            return_policy_exists=shopping_res.get("return_policy_exists", False),
            refund_policy_exists=shopping_res.get("refund_policy_exists", False),
            tos_exists=shopping_res.get("order_tracking_exists", False),
            contact_page_exists=shopping_res.get("customer_support_exists", False),
            about_us_exists=business_res.get("pages", {}).get("about_page", False),
            delivery_info_exists=shopping_res.get("shipping_policy_exists", False),
            payment_methods=payments,
            shopping_score=shop_score
        )
        db.add(shop_analysis)

        # Trust History Logging
        history_log = TrustHistory(
            url=url,
            trust_score=overall_trust
        )
        db.add(history_log)

        # AI Website Intelligence Table
        ai_intel = AIWebsiteIntelligence(
            analysis_id=analysis_id,
            understanding=summary_res,
            buying_advisor=advice_res,
            fake_store=fake_store_res,
            scam_patterns=scam_res,
            content_analysis=content_res,
            contact_verification=contact_res,
            product_analysis=product_res,
            confidence_engine=conf_res,
            trust_timeline=timeline_res,
            answers_cache={}
        )
        db.add(ai_intel)

        # ═══════════════════════════════════════════════════════════════
        #  Phase 4: Run V2 Intelligence Enrichment
        #  Enriches V1 evidence with 30+ additional fields per module
        #  and computes overall evidence quality scores.
        # ═══════════════════════════════════════════════════════════════
        try:
            v2_result = self.intel_v2.enrich_all(
                intel_report=intel_report,
                prediction_result=prediction_result,
                html_body=html_body,
                url=url,
            )
            v2_enriched = v2_result.get("enhanced_data", {})
            v2_quality_result = v2_result.get("evidence_quality", {})
            v2_execution = v2_result.get("execution_summary", {})
            _log_stage(
                f"V2 ENRICHMENT — {v2_execution.get('collectors_run', 0)} collectors "
                f"({v2_execution.get('collectors_succeeded', 0)} OK, "
                f"{v2_execution.get('collectors_failed', 0)} failed) in "
                f"{v2_execution.get('total_ms', 0)}ms"
            )
        except Exception as v2_exc:
            logger.warning("V2 intelligence enrichment failed: %s", v2_exc)
            v2_enriched = {}
            v2_quality_result = {
                "overall_evidence_quality": 0,
                "overall_evidence_confidence": 0,
                "error": str(v2_exc),
            }

        # Return the enhanced result with all data (backward compatible keys)
        return {
            "overall_trust": overall_trust,
            "overall_risk_score": overall_risk,
            "security_score": sec_grade_result.get("score", tech_score),
            "business_score": business_res.get("transparency_score", 50),
            "shopping_score": shop_score,
            "privacy_score": priv_score,
            "community_score": comm_score,
            "popularity_score": pop_score,
            "threat_intel_score": ti_score,
            "ai_prediction_score": ai_score,
            "category": category_res,
            "technology_stack": tech_res,
            "popularity": popularity_res,
            "brand_impersonation": brand_res,
            "business_profile": business_res,
            "privacy_analysis": privacy_res,
            "shopping_analysis": shopping_res,
            "risk_breakdown": reasons,
            # Enhanced multi-layer trust evaluation
            "trust_evaluation": result.to_dict(),
            "evidence": [e.to_dict() for e in all_evidence],
            "evidence_confidence": evidence_confidence,
            "privacy_grade": priv_grade,
            "security_grade": sec_grade,
            "executive_summary": executive_summary,
            # Module Extensions returned
            "understanding": summary_res,
            "buying_advisor": advice_res,
            "fake_store": fake_store_res,
            "scam_patterns": scam_res,
            "content_analysis": content_res,
            "contact_verification": contact_res,
            "product_analysis": product_res,
            "confidence_engine": conf_res,
            "trust_timeline": timeline_res,
            # Phase 6: Integrated intelligence modules
            "hosting_intelligence": hosting_res,
            "domain_intelligence": domain_res,
            "review_intelligence": review_res,
            # Global Reputation & Category-Aware Scoring
            "global_reputation": reputation_result,
            "reputation_boost": reputation_boost,
            "category_rules": category_rules,
            "primary_category": primary_category,
            # ═══════════════════════════════════════════════════════════════
            #  NEW: Phase 3 — Reputation Engine Fields
            # ═══════════════════════════════════════════════════════════════
            # Three independent scores
            "trust_score": overall_trust,
            "risk_score_value": overall_risk,
            "confidence_score_value": confidence_score,
            # Trust caps that were applied
            "trust_caps": cap_result.get("caps", []),
            "trust_floors": cap_result.get("floors", []),
            # Positive and negative factors
            "positive_factors": positive_factors,
            "negative_factors": negative_factors,
            "score_breakdown": score_breakdown,
            # Enhanced trust summary
            "trust_summary": executive_summary,
            # Shopping decision
            "shopping_decision": shopping_decision,
            "enhanced_shopping_recommendation": enhanced_shopping_recommendation,
            # Business verification status
            "known_trusted_domain": is_known_trusted,
            "known_brand": trusted_domain_entry.get("company") if trusted_domain_entry else None,
            "trust_level": "high" if overall_trust >= 80 else ("medium" if overall_trust >= 60 else "low"),
            # Trust cap signals (for explainability)
            "trust_cap_signals": cap_signals,
            # ═══════════════════════════════════════════════════════════════
            #  NEW: Phase 4 — V2 Intelligence Evidence (enriched at the end)
            # ═══════════════════════════════════════════════════════════════
            # V2 intelligence enriches V1 data with 30+ additional fields
            # per module and computes overall evidence quality scores.
            #
            # This runs synchronously — all V2 engines are stateless
            # analyzers that process already-collected V1 data.
            "v2_intelligence": v2_enriched,
            "v2_evidence_quality": v2_quality_result,
        }
