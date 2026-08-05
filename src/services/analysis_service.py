import logging
import time
from typing import Any

from src.database.repositories.analysis_repository import AnalysisRepository
from src.models.inference.predictor import PhishGuardPredictor
from src.services.website_intelligence.website_analysis_service import WebsiteAnalysisService

logger = logging.getLogger(__name__)


class AnalysisService:
    """Coordinates inference and presentation-ready, evidence-grounded explanations."""

    def __init__(self, analysis_repository: AnalysisRepository, website_analysis_service: WebsiteAnalysisService):
        self.predictor = PhishGuardPredictor()
        self.analysis_repository = analysis_repository
        self.website_analysis_service = website_analysis_service
        # Phase 8: Historical Intelligence integration (lazy-loaded, optional)
        self._historical_service = None

    @property
    def historical_service(self):
        """Lazy-load the Historical Intelligence service to avoid circular imports."""
        if self._historical_service is None:
            try:
                from src.services.historical_intelligence import HistoricalIntelligenceService
                self._historical_service = HistoricalIntelligenceService()
            except Exception as e:
                logger.debug("Historical Intelligence service not available: %s", e)
        return self._historical_service

    def _record_historical_scan(
        self,
        url: str,
        prediction: dict[str, Any],
        website_intelligence: dict[str, Any],
        processing_time_ms: float,
    ) -> None:
        """
        Phase 8 integration: Record the scan in the Historical Intelligence system.
        This is additive and does not modify the scan pipeline.
        Errors are caught and logged so they never break the analysis flow.
        """
        from urllib.parse import urlparse
        try:
            svc = self.historical_service
            if svc is None:
                return
            parsed = urlparse(url)
            domain = parsed.hostname or url
            trust_score = float(prediction.get("phishing_probability", 50))
            if prediction.get("prediction", "").lower() == "legitimate":
                trust_score = 100 - trust_score
            elif prediction.get("prediction", "").lower() == "phishing":
                trust_score = trust_score
            else:
                trust_score = 50
            svc.record_scan(
                domain=domain,
                url=url,
                trust_score=trust_score,
                confidence=float(prediction.get("confidence", 0.5)),
                final_verdict=prediction.get("prediction", "unknown").lower(),
                risk_score=trust_score,
                collector_results=website_intelligence,
                evidence_graph={
                    "url": url,
                    "domain": domain,
                    "shap_features": prediction.get("top_features", []),
                },
                contradictions=[],
                risk_factors=[],
                positive_signals=[],
                negative_signals=[],
                processing_time_ms=processing_time_ms,
            )
            logger.debug("Historical scan recorded for %s", domain)
        except Exception as e:
            logger.warning("Failed to record historical scan (non-critical): %s", e)

    async def analyze_url(self, url: str) -> dict[str, Any]:
        start = time.time()
        prediction = self.predictor.predict(url)
        website_intelligence = await self.website_analysis_service.analyze(url)
        processing_time = round((time.time() - start) * 1000, 2)
        score = float(prediction["phishing_probability"])
        top_features = prediction.get("top_features", [])
        total_impact = sum(abs(float(item["impact"])) for item in top_features) or 1.0
        shap_features = [
            {
                "feature_name": item["feature"], "shap_value": float(item["impact"]),
                "abs_shap_value": abs(float(item["impact"])), "feature_value": item.get("value"),
                "importance_percent": round(abs(float(item["impact"])) / total_impact * 100, 1),
                "explanation": self._feature_explanation(item["feature"], float(item["impact"])), "rank": index,
            }
            for index, item in enumerate(top_features, start=1)
        ]
        breakdown = self._risk_breakdown(score, website_intelligence, shap_features)
        analysis = self.analysis_repository.save(url=url, final_verdict=prediction["prediction"].lower(), confidence_score=prediction["confidence"], risk_score=score, processing_time_ms=processing_time)

        # Phase 8: Record scan in Historical Intelligence (non-blocking, errors caught)
        self._record_historical_scan(url, prediction, website_intelligence, processing_time)

        return {
            "analysis_id": analysis.id, "url": url, "status": "completed", "final_verdict": prediction["prediction"],
            "confidence_score": prediction["confidence"],
            "risk_score": {"score": score, "band": "High" if prediction["prediction"] == "Phishing" else "Safe", "band_label": "High Risk" if prediction["prediction"] == "Phishing" else "Safe", "band_color": "red" if prediction["prediction"] == "Phishing" else "green", "reasons": [item["reason"] for item in breakdown]},
            "model_predictions": prediction.get("model_predictions", []), "top_shap_features": shap_features,
            "risk_breakdown": breakdown, "executive_summary": self._executive_summary(prediction, breakdown),
            "global_feature_importance": prediction.get("global_feature_importance", []),
            "shap": {"available": bool(shap_features), "reason": None if shap_features else "SHAP explanation unavailable."},
            "processing_time_ms": processing_time, "submitted_at": analysis.submitted_at, **website_intelligence,
        }

    @staticmethod
    def _feature_explanation(feature: str, impact: float) -> str:
        direction = "increases" if impact > 0 else "reduces"
        return f"{feature.replace('_', ' ').title()} {direction} the phishing probability for this URL."

    def _risk_breakdown(self, score: float, intel: dict[str, Any], shap_features: list[dict[str, Any]]) -> list[dict[str, Any]]:
        evidence: list[tuple[str, str, float]] = []
        website = intel.get("website_information") or {}
        ssl = intel.get("ssl_certificate") or {}
        whois = intel.get("whois") or {}
        stats = intel.get("url_statistics") or {}
        http = intel.get("http_response") or {}
        if website and not website.get("https_enabled", True): evidence.append(("HTTP instead of HTTPS", "The site does not use an encrypted HTTPS connection.", 1.0))
        if ssl and not ssl.get("certificate_valid", True): evidence.append(("Invalid SSL Certificate", "Certificate validation failed or no trusted certificate was found.", 1.2))
        if whois.get("domain_age_days") is not None and whois["domain_age_days"] < 90: evidence.append(("Newly Registered Domain", "The domain is less than 90 days old.", 0.8))
        if stats.get("entropy", 0) > 4.5: evidence.append(("High URL Entropy", "The URL structure is unusually complex.", 0.6))
        if http.get("redirect_count", 0) > 1: evidence.append(("Multiple Redirects", "The URL redirects through more than one destination.", 0.5))
        for feature in shap_features[:3]:
            if feature["shap_value"] > 0: evidence.append((feature["feature_name"].replace("_", " ").title(), feature["explanation"], max(feature["abs_shap_value"], .1)))
        if not evidence: evidence.append(("Machine-learning risk assessment", "The score reflects the model's observed URL characteristics.", 1.0))
        weight_total = sum(item[2] for item in evidence)
        raw = [round(score * item[2] / weight_total, 2) for item in evidence]
        raw[-1] = round(score - sum(raw[:-1]), 2)  # exact displayed total, including decimals
        return [{"reason": item[0], "description": item[1], "score": value} for item, value in zip(evidence, raw)]

    @staticmethod
    def _executive_summary(prediction: dict[str, Any], breakdown: list[dict[str, Any]]) -> str:
        signals = "; ".join(f"{item['reason'].lower()} ({item['description'].lower()})" for item in breakdown[:4])
        verdict = prediction["prediction"].lower()
        return (
            f"This website is classified as {verdict} with a phishing risk score of {prediction['phishing_probability']:.1f} out of 100. "
            f"The assessment is based on evidence observed during this scan: {signals}. These indicators were combined by the deployed machine-learning model, rather than inferred from unverified information. "
            "A risk score is not proof of malicious intent, but it is a practical signal to avoid entering credentials or payment information until the destination has been independently verified. "
            "Review the certificate, domain ownership, and destination before proceeding."
        )

