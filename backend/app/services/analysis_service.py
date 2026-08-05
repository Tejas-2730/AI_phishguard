"""
PhishGuard – Analysis Service
================================
Orchestrates the complete URL analysis pipeline:
  1. Check deduplication cache (url_hash lookup)
  2. Create URLAnalysis DB record (status=pending)
  3. Feature extraction (async: URL, WHOIS, SSL, HTML, ThreatIntel in parallel)
  4. Store url_features
  5. ML ensemble inference → predictions
  6. SHAP local explanation
  7. Risk score computation
  8. Store all results → DB
  9. Return AnalysisResponse

Architecture decisions:
  - All DB writes use a single session passed from the endpoint. This ensures
    atomicity: if any step fails, the entire analysis can be rolled back to
    status='failed' without partial writes.
  - url_hash deduplication: SHA-256 of the normalised URL. Cache TTL is
    configurable (default: 24 hours). Cached hits skip feature extraction
    and ML inference entirely, returning results in < 10 ms.
  - asyncio.gather() runs WHOIS, SSL, HTML, and ThreatIntel concurrently.
    URL features (offline, <1 ms) are computed synchronously first.
  - Each analysis step catches its own exceptions and logs them without
    re-raising, so a WHOIS timeout doesn't prevent ML inference from running.
"""
from __future__ import annotations

import sys
import asyncio
from pathlib import Path
project_root = str(Path(__file__).resolve().parents[3])
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from sqlalchemy.orm import selectinload

import hashlib
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse, urlunparse

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analysis import URLAnalysis, URLFeatures
from app.models.threat_intel import (
    ThreatIntelligenceReport,
    VirusTotalResult,
    SafeBrowsingResult,
    AbuseIPDBResult,
    WHOISResult,
    SSLResult,
)
from app.models.ml_models import (
    Prediction, RiskScore, SHAPExplanation, SHAPFeatureImportance,
    MLModel, ModelVersion,
)
from app.models.trust import (
    TrustScore, BusinessInfo, ShoppingAnalysis, PrivacyAnalysis, ReviewSummary,
    BusinessProfile, CustomerReviewSummary, CommunityReports, TechnologyStack,
    PopularitySignals, WebsiteProfile, AIWebsiteIntelligence,
)
from app.schemas.api_schemas import (
    AnalysisResponse,
    RiskScoreResponse,
    ThreatIntelSummaryResponse,
    ModelPredictionResponse,
    SHAPFeatureItem,
    FeatureVectorResponse,
)
from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

def _get_intel_cache_path(analysis_id: uuid.UUID) -> Path:
    cache_dir = Path(__file__).resolve().parents[2] / "intel_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir / f"{analysis_id}.json"

def _save_intel_cache(analysis_id: uuid.UUID, intel_report: dict[str, Any] | None) -> None:
    if not intel_report:
        return
    import json
    try:
        path = _get_intel_cache_path(analysis_id)
        path.write_text(json.dumps(intel_report, default=str), encoding="utf-8")
    except Exception as e:
        logger.warning("Failed to save website intelligence cache: %s", e)

def _load_intel_cache(analysis_id: uuid.UUID) -> dict[str, Any] | None:
    import json
    try:
        path = _get_intel_cache_path(analysis_id)
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        logger.warning("Failed to load website intelligence cache: %s", e)
    return None


class AnalysisService:
    """
    Orchestrates the full URL analysis pipeline.

    Usage (from endpoint):
        service = AnalysisService()
        response = await service.analyze(url, db, user_id, options)
    """

    CACHE_TTL_HOURS: int = 24

    # Hard cap on how long trust enrichment may run inside a scan. The trust
    # engine performs dozens of network lookups (Wikipedia, GitHub, Cloudflare,
    # popularity engines …) and can take 30–60s+. If it exceeds this budget the
    # scan continues with ML + risk + SHAP results only.
    TRUST_TIMEOUT_SECONDS: float = 45.0

    # The _build_response fallback only enriches legacy/historical records
    # (a nice-to-have), so it gets a tighter budget to keep cached scans fast
    # while still enforcing Task 6 isolation.
    TRUST_FALLBACK_TIMEOUT_SECONDS: float = 15.0

    async def analyze(
        self,
        url: str,
        db: AsyncSession,
        user_id: uuid.UUID | None,
        include_threat_intel: bool = True,
        include_content: bool = False,
    ) -> AnalysisResponse:
        """
        Run the complete analysis pipeline for one URL.

        Args:
            url:                  Raw URL string.
            db:                   Async SQLAlchemy session.
            user_id:              Authenticated user ID (None for anonymous).
            include_threat_intel: Query VirusTotal, GSB, AbuseIPDB.
            include_content:      Fetch and parse HTML content.

        Returns:
            AnalysisResponse with all analysis results.
        """
        t0 = time.monotonic()
        
        def log_timing(msg: str):
            logger.warning(msg)
            try:
                import os
                log_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "timing.log")
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(f"[{datetime.now().isoformat()}] [ANALYSIS_PIPELINE] {msg}\n")
                    f.flush()
            except Exception as e:
                import sys
                sys.stderr.write(f"LOG_TIMING_ERROR: {e}\n")
                sys.stderr.flush()

        normalised_url = self._normalise_url(url)
        log_timing(f"[TIMING] URL normalized: {normalised_url} in {time.monotonic() - t0:.4f}s")
        url_hash = self._hash_url(normalised_url)

        # ── 1. Deduplication cache check ──────────────────────────────────
        t_cache = time.monotonic()
        cached = await self._check_cache(url_hash, db)
        log_timing(f"[TIMING] Cache check took {time.monotonic() - t_cache:.4f}s")

        if cached:
            logger.info("Cache hit for url_hash=%s", url_hash[:16])
            intel_report = _load_intel_cache(cached.id)
            if intel_report is None:
                from src.services.website_intelligence.website_analysis_service import WebsiteAnalysisService
                web_analysis = WebsiteAnalysisService()
                intel_report = await web_analysis.analyze(normalised_url)
                _save_intel_cache(cached.id, intel_report)
            t_resp = time.monotonic()
            resp = await self._build_response(cached, db, is_cached=True, intel_report=intel_report)
            log_timing(f"[TIMING] Response construction (cached) took {time.monotonic() - t_resp:.4f}s")
            return resp

        # ── 2. Create analysis record ──────────────────────────────────────
        analysis = URLAnalysis(
            user_id=user_id,
            url=normalised_url,
            url_hash=url_hash,
            status="processing",
        )
        db.add(analysis)
        await db.flush()  # get analysis.id
        analysis_id = analysis.id

        try:
            # ── 3. Parallel Feature Extraction and Website Intelligence ──
            from src.services.website_intelligence.website_analysis_service import WebsiteAnalysisService
            web_analysis = WebsiteAnalysisService()

            t_parallel = time.monotonic()
            task_feats = asyncio.create_task(
                self._extract_all_features(normalised_url, include_threat_intel, include_content)
            )
            task_intel = asyncio.create_task(
                web_analysis.analyze(normalised_url)
            )
            
            features_dict, ti_data = await task_feats
            intel_report = await task_intel
            log_timing(f"[TIMING] Parallel extraction took {time.monotonic() - t_parallel:.4f}s")

            # ── 4. Store features ──────────────────────────────────────────
            t_store_feats = time.monotonic()
            features_dict["timings"] = {
                "dns": intel_report.get("dns_time_ms", 0.0) if intel_report else 0.0,
                "whois": intel_report.get("whois_time_ms", 0.0) if intel_report else 0.0,
                "ssl": intel_report.get("ssl_time_ms", 0.0) if intel_report else 0.0,
                "http": intel_report.get("http_time_ms", 0.0) if intel_report else 0.0,
            }
            await self._store_features(analysis.id, features_dict, db)
            log_timing(f"[TIMING] Store features took {time.monotonic() - t_store_feats:.4f}s")

            # ── 5. Store threat intel ──────────────────────────────────────
            if ti_data and include_threat_intel:
                t_store_ti = time.monotonic()
                await self._store_threat_intel(analysis.id, ti_data, db)
                log_timing(f"[TIMING] Store threat intel took {time.monotonic() - t_store_ti:.4f}s")

            # ── 6. ML ensemble inference ───────────────────────────────────
            t_inference = time.monotonic()
            prediction_result = await self._run_inference(features_dict, ti_data or {}, compute_shap=True)
            ml_time_ms = round((time.monotonic() - t_inference) * 1000, 2)
            features_dict["timings"]["ml"] = ml_time_ms
            log_timing(f"[TIMING] ML ensemble inference took {time.monotonic() - t_inference:.4f}s")

            # ── 7. Store predictions ───────────────────────────────────────
            t_store_pred = time.monotonic()
            await self._store_predictions(analysis.id, prediction_result, db)
            log_timing(f"[TIMING] Store predictions took {time.monotonic() - t_store_pred:.4f}s")

            # ── 7.5. Store risk score ──────────────────────────────────────
            t_store_risk = time.monotonic()
            await self._store_risk_score(analysis.id, prediction_result, db)
            log_timing(f"[TIMING] Store risk score took {time.monotonic() - t_store_risk:.4f}s")

            # ── 8. Store SHAP ──────────────────────────────────────────────
            t_store_shap = time.monotonic()
            await self._store_shap(analysis.id, prediction_result, db)
            from src.services.website_intelligence.cache_manager import CacheManager
            cache = CacheManager()
            cache.set("shap_status", str(analysis.id), "completed")
            shap_time_ms = round((time.monotonic() - t_store_shap) * 1000, 2)
            features_dict["timings"]["shap"] = shap_time_ms
            log_timing(f"[TIMING] Store SHAP took {time.monotonic() - t_store_shap:.4f}s")

            # ── 8.5. Generate and store LIME ───────────────────────────────
            t_lime = time.monotonic()
            lime_reasons = []
            try:
                from app.services.lime_service import LIMEService
                lime_service = LIMEService(num_perturbations=50)
                # Run LIME in a worker thread to keep the event loop non-blocking
                lime_reasons = await asyncio.to_thread(
                    lime_service.explain_local,
                    features_dict,
                    ti_data or {},
                    prediction_result.get("prediction", "phishing")
                )
                await self._store_lime(analysis.id, prediction_result.get("prediction", "phishing"), lime_reasons, db)
            except Exception as lime_exc:
                logger.warning("Failed to generate or store LIME explanation: %s", lime_exc)
            lime_time_ms = round((time.monotonic() - t_lime) * 1000, 2)
            features_dict["timings"]["lime"] = lime_time_ms
            log_timing(f"[TIMING] LIME generation took {time.monotonic() - t_lime:.4f}s")

            # ── 9.0. Persist core ML results before heavy trust enrichment ─
            # The trust engine can open its own sessions / commit internally,
            # which expires the shared session and causes StaleDataError on the
            # final UPDATE. Persisting the core analysis row first guarantees
            # the scan result survives even if trust enrichment misbehaves.
            t_persist = time.monotonic()
            await db.commit()
            log_timing(f"[TIMING] Core persistence commit took {time.monotonic() - t_persist:.4f}s")

            # ── 9.5. Calculate and save Website Trust scores ───────────────
            # TRUST ISOLATION: the trust engine is expensive (36s+ typical)
            # and may open its own sessions / commit internally. It must never
            # break the URL analysis: enforce a hard timeout, catch ALL
            # failures, roll back the shared session, and log a warning only.
            t_trust = time.monotonic()
            trust_engine_data = {}
            try:
                from src.services.website_intelligence.trust_analysis_service import TrustAnalysisService
                trust_service = TrustAnalysisService()
                trust_engine_data = await asyncio.wait_for(
                    trust_service.calculate_and_save_trust(
                        analysis.id,
                        normalised_url,
                        intel_report or {},
                        prediction_result or {},
                        db
                    ),
                    timeout=self.TRUST_TIMEOUT_SECONDS,
                )
                # Merge trust engine enhanced data into prediction_result
                if isinstance(trust_engine_data, dict):
                    prediction_result["trust_evaluation"] = trust_engine_data.get("trust_evaluation")
                    prediction_result["evidence"] = trust_engine_data.get("evidence")
                    prediction_result["evidence_confidence"] = trust_engine_data.get("evidence_confidence")
                    prediction_result["security_grade"] = trust_engine_data.get("security_grade")
                    prediction_result["executive_summary"] = trust_engine_data.get("executive_summary")
                    prediction_result["overall_risk_score"] = trust_engine_data.get("overall_risk_score")
                    prediction_result["popularity_score"] = trust_engine_data.get("popularity_score")
                    prediction_result["threat_intel_score"] = trust_engine_data.get("threat_intel_score")
                    prediction_result["ai_prediction_score"] = trust_engine_data.get("ai_prediction_score")
            except asyncio.TimeoutError:  # py3.11: built-in TimeoutError
                logger.warning(
                    "Trust analysis timed out after %.1fs — continuing without trust enrichment",
                    self.TRUST_TIMEOUT_SECONDS,
                )
                try:
                    await db.rollback()
                except Exception:
                    pass
            except Exception as e:
                logger.warning("Trust analysis calculation skipped or failed: %s", e)
                # Reset the shared session so the final status update below
                # never hits a stale/rolled-back transaction.
                try:
                    await db.rollback()
                except Exception:
                    pass
            log_timing(f"[TIMING] Trust analysis took {time.monotonic() - t_trust:.4f}s")

            # ── 10. Update analysis status ─────────────────────────────────
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            # Re-load the row: the trust engine may have committed/expired the
            # session, so the in-memory object could be stale or detached.
            reloaded = await db.execute(
                select(URLAnalysis).where(URLAnalysis.id == analysis_id)
            )
            analysis = reloaded.scalar_one_or_none()
            if analysis is None:
                # Row was removed by an inner session – recreate it so the scan
                # never silently disappears from history.
                analysis = URLAnalysis(
                    id=analysis_id,
                    user_id=user_id,
                    url=normalised_url,
                    url_hash=url_hash,
                    status="processing",
                )
                db.add(analysis)
                await db.flush()
            analysis.status            = "completed"
            analysis.final_verdict     = prediction_result.get("prediction")
            raw_conf = float(prediction_result.get("confidence") or 0.5)
            if analysis.final_verdict == "legitimate" and raw_conf < 0.5:
                db_conf = 1.0 - raw_conf
            else:
                db_conf = raw_conf
            analysis.confidence_score  = db_conf
            analysis.completed_at      = datetime.now(tz=timezone.utc)
            analysis.processing_time_ms = elapsed_ms

            t_commit = time.monotonic()
            await db.commit()
            log_timing(f"[TIMING] Database commit took {time.monotonic() - t_commit:.4f}s")
            
            t_refresh = time.monotonic()
            await db.refresh(analysis)
            log_timing(f"[TIMING] Database refresh took {time.monotonic() - t_refresh:.4f}s")

            logger.info(
                "Analysis complete: id=%s verdict=%s score=%d time=%dms",
                analysis.id,
                analysis.final_verdict,
                prediction_result.get("risk_score", {}).get("score", 0),
                elapsed_ms,
            )

            # ── 10.5. SOC alert auto-generation ─────────────────────────
            # When the ML pipeline flags a HIGH/CRITICAL risk URL, create a
            # SOC alert automatically (idempotent per analysis). Failures
            # never break the scan – alerts are best-effort enrichment.
            try:
                from app.models.soc import Alert as SOCAlert
                risk_payload = prediction_result.get("risk_score", {}) or {}
                score = int(risk_payload.get("score", 0) or 0)
                band = risk_payload.get("band", "low_risk")
                # Fire an alert for any HIGH+ risk (the engine's medium_risk
                # band already maps to the dashboard 'high' bucket; scores here
                # typically top out ~58-75). CRITICAL for score > 80 per spec.
                high_bands = {"high_risk", "medium_risk"}
                if band in high_bands or score > 80:
                    existing = (await db.execute(
                        select(SOCAlert).where(SOCAlert.analysis_id == analysis.id)
                    )).scalar_one_or_none()
                    if existing is None:
                        domain = _hostname(normalised_url)
                        severity = "critical" if (score > 80 or band == "high_risk") else "high"
                        alert = SOCAlert(
                            title=f"{'CRITICAL' if severity == 'critical' else 'HIGH'} phishing risk detected: {domain}",
                            description=(
                                f"Automated ML alert — risk score {score}/100 "
                                f"(verdict: {analysis.final_verdict}). "
                                + "; ".join(
                                    risk_payload.get("reasons", [])[:3]
                                )
                            ),
                            severity=severity,
                            priority=severity,
                            status="new",
                            confidence=float(analysis.confidence_score or 0.5),
                            analysis_id=analysis.id,
                            domain=domain,
                            source="phishguard_ml",
                            recommended_action=(
                                "Block the domain and investigate immediately."
                                if severity == "critical"
                                else "Escalate for analyst review."
                            ),
                        )
                        db.add(alert)
                        await db.commit()
                        logger.info("SOC alert created for analysis %s (score=%d, severity=%s)", analysis.id, score, severity)
            except Exception as alert_exc:
                logger.warning("SOC alert creation skipped: %s", alert_exc)
                try:
                    await db.rollback()
                except Exception:
                    pass

            _save_intel_cache(analysis.id, intel_report)
            
            t_resp = time.monotonic()
            resp = await self._build_response(analysis, db, prediction_result=prediction_result, intel_report=intel_report)
            log_timing(f"[TIMING] Response construction took {time.monotonic() - t_resp:.4f}s")
            return resp

        except Exception as exc:
            logger.exception("Analysis failed for URL %s: %s", normalised_url[:80], exc)
            # The transaction may be in a rolled-back/pending state (the trust
            # engine commits internally and expires the shared session). Reset
            # it, then persist a 'failed' status with a fresh UPDATE so we
            # never touch a possibly-stale/expired ORM object.
            try:
                await db.rollback()
            except Exception:
                pass
            try:
                from sqlalchemy import update as sa_update
                await db.execute(
                    sa_update(URLAnalysis)
                    .where(URLAnalysis.id == analysis_id)
                    .values(
                        status="failed",
                        error_message=str(exc)[:500],
                        completed_at=datetime.now(tz=timezone.utc),
                    )
                )
                await db.commit()
            except Exception:
                logger.warning("Failed to persist 'failed' status for analysis %s", analysis_id)
            
            from fastapi import HTTPException
            from starlette import status as http_status
            from src.services.website_intelligence.website_analysis_service import WebsiteAnalysisService
            friendly_err = WebsiteAnalysisService()._map_error_message(exc, "Scan")
            raise HTTPException(
                status_code=http_status.HTTP_400_BAD_REQUEST,
                detail=friendly_err
            )

    # ── Private: feature extraction ────────────────────────────────────────

    async def _extract_all_features(
        self, url: str, include_ti: bool, include_content: bool
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Run all feature extractors concurrently. Returns (features_dict, ti_dict)."""
        import asyncio

        from app.features.extractors.url_extractor import URLFeatureExtractor
        from app.features.extractors.whois_extractor import WHOISFeatureExtractor
        from app.features.extractors.ssl_extractor import SSLFeatureExtractor
        from app.features.extractors.threat_intel_extractor import ThreatIntelExtractor

        url_ext   = URLFeatureExtractor()
        whois_ext = WHOISFeatureExtractor()
        ssl_ext   = SSLFeatureExtractor()

        # URL features are offline (no network, <1 ms)
        url_feats = url_ext.extract(url)

        # Build async tasks for network-bound extractors
        tasks: list[asyncio.Task] = [
            asyncio.create_task(
                self._safe_extract(whois_ext.extract(url), "WHOIS")
            ),
            asyncio.create_task(
                self._safe_extract(ssl_ext.extract(url), "SSL")
            ),
        ]

        if include_content:
            from app.features.extractors.html_extractor import HTMLFeatureExtractor
            html_ext = HTMLFeatureExtractor()
            tasks.append(
                asyncio.create_task(
                    self._safe_extract(html_ext.extract(url), "HTML")
                )
            )

        if include_ti:
            ti_ext = ThreatIntelExtractor(
                vt_api_key=settings.VIRUSTOTAL_API_KEY,
                gsb_api_key=settings.GOOGLE_SAFE_BROWSING_API_KEY,
                abuseipdb_api_key=settings.ABUSEIPDB_API_KEY,
            )
            tasks.append(
                asyncio.create_task(
                    self._safe_extract(ti_ext.extract(url), "ThreatIntel")
                )
            )

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Parse results
        whois_feats   = results[0] if not isinstance(results[0], Exception) else None
        ssl_feats     = results[1] if not isinstance(results[1], Exception) else None
        html_feats    = None
        ti_feats      = None

        idx = 2
        if include_content:
            html_feats = results[idx] if not isinstance(results[idx], Exception) else None
            idx += 1
        if include_ti:
            ti_feats = results[idx] if not isinstance(results[idx], Exception) else None

        # Merge into flat dict
        features: dict[str, Any] = {}
        for schema in [url_feats, whois_feats, ssl_feats, html_feats]:
            if schema is not None:
                try:
                    features.update({
                        k: v for k, v in schema.model_dump().items()
                        if v is not None
                    })
                except Exception:
                    pass

        ti_dict: dict[str, Any] | None = None
        if ti_feats is not None:
            try:
                ti_dict = ti_feats.model_dump()
                # Add threat intel numerics to main features dict too
                features.update({
                    k: v for k, v in ti_dict.items()
                    if k.startswith(("vt_", "gsb_", "abuseipdb_")) and v is not None
                })
            except Exception:
                pass

        return features, ti_dict

    @staticmethod
    async def _safe_extract(coro: Any, name: str) -> Any:
        """Wrap an awaitable so exceptions are caught and logged, not propagated."""
        try:
            return await coro
        except Exception as exc:
            logger.warning("[%s] extraction failed: %s", name, exc)
            return None

    # ── Private: DB storage ────────────────────────────────────────────────

    async def _store_features(
        self, analysis_id: uuid.UUID, features: dict[str, Any], db: AsyncSession
    ) -> None:
        """Write the feature vector to url_features table."""
        # Map feature dict to URLFeatures columns
        url_feat = URLFeatures(analysis_id=analysis_id)
        for col in URLFeatures.__table__.columns:
            if col.name in ("id", "analysis_id", "created_at", "updated_at"):
                continue
            val = features.get(col.name)
            if val is not None:
                try:
                    setattr(url_feat, col.name, val)
                except Exception:
                    pass
        url_feat.extracted_at = datetime.now(tz=timezone.utc)
        url_feat.raw_features = {"timings": features.get("timings")}
        db.add(url_feat)

    async def _store_threat_intel(
        self,
        analysis_id: uuid.UUID,
        ti_data: dict[str, Any],
        db: AsyncSession,
    ) -> None:
        """Write threat intelligence results to their respective tables."""
        # Parent report
        vt_mal = int(ti_data.get("vt_malicious_count") or 0)
        gsb    = bool(ti_data.get("gsb_is_unsafe", False))
        abuse  = int(ti_data.get("abuseipdb_confidence_score") or 0)

        threat_count = (1 if vt_mal > 0 else 0) + (1 if gsb else 0) + (1 if abuse >= 50 else 0)
        verdict = "malicious" if threat_count >= 2 else ("suspicious" if threat_count == 1 else "clean")

        report = ThreatIntelligenceReport(
            analysis_id=analysis_id,
            overall_verdict=verdict,
            threat_count=threat_count,
            sources_queried=3,
        )
        db.add(report)
        await db.flush()

        # VirusTotal
        if any(k.startswith("vt_") for k in ti_data):
            vt = VirusTotalResult(
                report_id=report.id,
                malicious_count=int(ti_data.get("vt_malicious_count") or 0),
                suspicious_count=int(ti_data.get("vt_suspicious_count") or 0),
                harmless_count=int(ti_data.get("vt_harmless_count") or 0),
                reputation_score=int(ti_data.get("vt_reputation_score") or 0),
            )
            db.add(vt)

        # Google Safe Browsing
        if "gsb_is_unsafe" in ti_data:
            gsb_result = SafeBrowsingResult(
                report_id=report.id,
                is_unsafe=bool(ti_data.get("gsb_is_unsafe", False)),
                threat_type=ti_data.get("gsb_threat_type"),
                match_count=int(ti_data.get("gsb_match_count") or 0),
            )
            db.add(gsb_result)

        # AbuseIPDB
        if "abuseipdb_confidence_score" in ti_data:
            abuse_result = AbuseIPDBResult(
                report_id=report.id,
                abuse_confidence_score=int(ti_data.get("abuseipdb_confidence_score") or 0),
                total_reports=int(ti_data.get("abuseipdb_total_reports") or 0),
                country_code=ti_data.get("abuseipdb_country_code"),
                isp=ti_data.get("abuseipdb_isp"),
                is_tor=bool(ti_data.get("abuseipdb_is_tor", False)),
            )
            db.add(abuse_result)

    async def _run_inference(
        self, features: dict[str, Any], ti_data: dict[str, Any], compute_shap: bool = True
    ) -> dict[str, Any]:
        """
        Run the ensemble prediction service.

        Uses the ML service client which routes to the dedicated phishguard-ml
        container when configured and falls back to in-process inference
        otherwise — so the response shape is identical either way.
        """
        try:
            from app.services.ml_client import run_prediction
            return await run_prediction(features, ti_data, compute_shap=compute_shap)
        except Exception as exc:
            logger.exception("ML inference failed: %s – using fallback", exc)
            return {
                "prediction": "unknown",
                "confidence": 0.5,
                "risk_score": {
                    "score": 50, "band": "medium_risk",
                    "band_label": "Medium Risk", "band_color": "#FF9800",
                    "ml_contribution": 0, "ti_contribution": 0,
                    "heuristic_contribution": 0, "reasons": ["Model inference unavailable"],
                },
                "base_predictions": [],
                "ensemble_method": "fallback",
                "top_shap_features": [],
                "inference_time_ms": 0.0,
            }

    async def _store_predictions(
        self,
        analysis_id: uuid.UUID,
        result: dict[str, Any],
        db: AsyncSession,
    ) -> None:
        """Store per-model predictions in the predictions table.

        Model registration is idempotent:
          - MLModel rows are looked up by model_type and only created when
            missing, so repeated scans never duplicate the models table
            (uq_models_name) or the model_versions table
            (uq_model_versions_semver).
          - ModelVersion is looked up by (model_id, version); existing
            versions are REUSED and re-activated when inactive instead of
            being recreated.
        """
        MODEL_TYPE_MAP = {
            "rf": "random_forest",
            "xgb": "xgboost",
            "dnn": "dnn",
            "ensemble": "ensemble",
        }
        MODEL_FILE_PATHS = {
            "random_forest": "models/random_forest/rf_model.joblib",
            "xgboost": "models/xgboost/xgb_model.joblib",
            "dnn": "models/dnn/dnn_best.keras",
            "ensemble": "models/ensemble/meta_learner.joblib",
        }

        async def _get_or_create_version(model_type: str) -> ModelVersion:
            """Return the active ModelVersion for a model type, creating it
            exactly once (idempotent across scans and workers).

            Under concurrency (multiple workers on PostgreSQL) two requests
            can race to insert the same MLModel name / ModelVersion semver.
            Each insert runs inside its own SAVEPOINT, so an IntegrityError
            on the unique constraint rolls back only that insert and            the winner's row is re-queried — the shared analysis transaction is
            never damaged.

            Race handling: under PostgreSQL READ COMMITTED the re-query can
            briefly return nothing when the concurrent winner has NOT yet
            committed. We retry a bounded number of times before giving up so
            a racing scan never 500s the whole analysis.
            """

            async def _query_ml():
                ml_result = await db.execute(
                    select(MLModel).where(MLModel.model_type == model_type).limit(1)
                )
                return ml_result.scalar_one_or_none()

            async def _requery_with_retry(query, attempts: int = 3):
                last = None
                for attempt in range(attempts):
                    last = await query()
                    if last is not None:
                        return last
                    await asyncio.sleep(0.05 * (attempt + 1))
                return last

            ml = await _query_ml()
            if ml is None:
                try:
                    async with db.begin_nested():
                        ml = MLModel(
                            name=f"GPT-OSS {model_type}",
                            model_type=model_type,
                            description=f"Auto-registered placeholder for {model_type}",
                            is_ensemble_member=(model_type == "ensemble"),
                        )
                        db.add(ml)
                        await db.flush()
                except IntegrityError:
                    # The SAVEPOINT was rolled back automatically by
                    # begin_nested(); the outer transaction (analysis record
                    # already flushed) is untouched. Re-query the winner.
                    ml = await _requery_with_retry(_query_ml)
                    if ml is None:
                        raise

            # Lookup by (model_id, version) — never re-insert an existing
            # version (uq_model_versions_semver). Reuse + activate instead.
            async def _query_mv():
                mv_result = await db.execute(
                    select(ModelVersion)
                    .where(
                        ModelVersion.model_id == ml.id,
                        ModelVersion.version == "1.0.0",
                    )
                    .limit(1)
                )
                return mv_result.scalar_one_or_none()

            mv = await _query_mv()
            if mv is None:
                try:
                    async with db.begin_nested():
                        mv = ModelVersion(
                            model_id=ml.id,
                            version="1.0.0",
                            file_path=MODEL_FILE_PATHS.get(model_type, "models/gpt_oss_120b.pt"),
                            is_active=True,
                            trained_at=datetime.now(timezone.utc),
                        )
                        db.add(mv)
                        await db.flush()
                except IntegrityError:
                    # SAVEPOINT rolled back automatically; outer transaction
                    # untouched. Re-query the existing version.
                    mv = await _requery_with_retry(_query_mv)
                    if mv is None:
                        raise
            elif not mv.is_active:
                mv.is_active = True
            return mv

        base_preds = result.get("base_predictions", [])
        for pred_data in base_preds:
            model_name = pred_data.get("model_name", "")
            model_type = MODEL_TYPE_MAP.get(model_name.lower(), model_name.lower())
            mv = await _get_or_create_version(model_type)
            p = Prediction(
                analysis_id=analysis_id,
                model_version_id=mv.id,
                verdict=pred_data.get("verdict", "unknown"),
                confidence=float(pred_data.get("confidence", 0.5)),
                inference_time_ms=pred_data.get("inference_time_ms"),
            )
            db.add(p)

        # ── Ensemble model registration (idempotent) ────────────────────
        # The ensemble itself is a first-class model (models table expects
        # model_type='ensemble' → ModelVersion 1.0.0). Register its version
        # once so admin / models endpoints show the complete registry.
        ensemble_mv = await _get_or_create_version("ensemble")
        ensemble_pred = Prediction(
            analysis_id=analysis_id,
            model_version_id=ensemble_mv.id,
            verdict=result.get("prediction", "unknown"),
            confidence=float(result.get("confidence", 0.5)),
            inference_time_ms=result.get("inference_time_ms"),
        )
        db.add(ensemble_pred)

    async def _store_shap(
        self,
        analysis_id: uuid.UUID,
        result: dict[str, Any],
        db: AsyncSession,
    ) -> None:
        """Store SHAP local explanation."""
        top_features = result.get("top_shap_features", [])
        if not top_features:
            return

        shap_exp = SHAPExplanation(
            analysis_id=analysis_id,
            explanation_type="local",
            feature_names=[f["feature_name"] for f in top_features],
            shap_values=[f["shap_value"] for f in top_features],
        )
        db.add(shap_exp)
        await db.flush()

        for feat in top_features:
            sfi = SHAPFeatureImportance(
                explanation_id=shap_exp.id,
                feature_name=feat["feature_name"],
                shap_value=float(feat["shap_value"]),
                abs_shap_value=float(feat["abs_shap_value"]),
                feature_value=feat.get("feature_value"),
                rank=int(feat["rank"]),
            )
            db.add(sfi)

    async def _store_lime(
        self,
        analysis_id: uuid.UUID,
        verdict: str,
        reasons: list[str],
        db: AsyncSession,
    ) -> None:
        """Store LIME local explanation."""
        from app.models.ml_models import LIMEExplanation, ModelVersion, MLModel
        mv_id = None
        try:
            ensemble_mv = (await db.execute(
                select(ModelVersion)
                .join(MLModel)
                .where(MLModel.model_type == "ensemble", ModelVersion.version == "1.0.0")
                .limit(1)
            )).scalar_one_or_none()
            if ensemble_mv:
                mv_id = ensemble_mv.id
        except Exception:
            pass

        lime_exp = LIMEExplanation(
            analysis_id=analysis_id,
            model_version_id=mv_id,
            prediction=verdict,
            reasons=reasons,
        )
        db.add(lime_exp)

    async def _store_risk_score(
        self,
        analysis_id: uuid.UUID,
        result: dict[str, Any],
        db: AsyncSession,
    ) -> None:
        """Store risk score."""
        rs_data = result.get("risk_score", {})
        if not rs_data:
            return
        rs = RiskScore(
            analysis_id=analysis_id,
            score=int(rs_data.get("score", 50)),
            band=rs_data.get("band", "medium_risk"),
            ml_contribution=rs_data.get("ml_contribution"),
            ti_contribution=rs_data.get("ti_contribution"),
            heuristic_contribution=rs_data.get("heuristic_contribution"),
            reasons=rs_data.get("reasons", []),
        )
        db.add(rs)

    # ── Private: utilities ─────────────────────────────────────────────────

    async def _check_cache(
        self, url_hash: str, db: AsyncSession
    ) -> URLAnalysis | None:
        cutoff = datetime.now(tz=timezone.utc) - timedelta(hours=self.CACHE_TTL_HOURS)
        result = await db.execute(
            select(URLAnalysis).where(
                URLAnalysis.url_hash == url_hash,
                URLAnalysis.status == "completed",
                URLAnalysis.submitted_at >= cutoff,
            ).order_by(URLAnalysis.submitted_at.desc()).limit(1)
        )
        return result.scalar_one_or_none()


    async def _build_response(
        self,
        analysis: URLAnalysis,
        db: AsyncSession,
        is_cached: bool = False,
        prediction_result: dict[str, Any] | None = None,
        intel_report: dict[str, Any] | None = None,
    ) -> AnalysisResponse:
        """Build the complete AnalysisResponse from DB records."""

        # Ensure we have website intelligence loaded
        if intel_report is None:
            # 1. Try to load from cache
            intel_report = _load_intel_cache(analysis.id)
            
            # 2. If not in cache, resolve dynamically
            if intel_report is None:
                try:
                    from src.services.website_intelligence.website_analysis_service import WebsiteAnalysisService
                    web_analysis = WebsiteAnalysisService()
                    # Same Task 6 isolation as the trust engine: the website
                    # analysis orchestrator performs dozens of network lookups
                    # and can take 30-60s+. Bound it so cached/historical scan
                    # responses never stall on this nice-to-have enrichment.
                    intel_report = await asyncio.wait_for(
                        asyncio.to_thread(web_analysis.analyze, analysis.url),
                        timeout=self.TRUST_FALLBACK_TIMEOUT_SECONDS,
                    )
                    _save_intel_cache(analysis.id, intel_report)
                except Exception as exc:
                    logger.warning("Failed to resolve website intelligence dynamically: %s", exc)

        # Load all relationships eagerly
        result = await db.execute(
            select(URLAnalysis)
            .options(
                selectinload(URLAnalysis.risk_score),
                selectinload(URLAnalysis.features),

                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.virustotal),

                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.safe_browsing),

                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.abuseipdb),

                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.whois),

                selectinload(URLAnalysis.threat_intel)
                .selectinload(ThreatIntelligenceReport.ssl),

                selectinload(URLAnalysis.predictions)
                .selectinload(Prediction.model_version)
                .selectinload(ModelVersion.model),

                selectinload(URLAnalysis.shap_explanations)
                .selectinload(SHAPExplanation.feature_importances),

                selectinload(URLAnalysis.lime_explanations),
            )
            .where(URLAnalysis.id == analysis.id)
        )

        analysis = result.scalar_one()

        confidence_val = analysis.confidence_score
        if confidence_val is not None:
            if confidence_val <= 1.0:
                confidence_val = confidence_val * 100.0

        risk_resp = None
        if analysis.risk_score:
            rs = analysis.risk_score
            risk_resp = RiskScoreResponse(
                score=rs.score,
                band=rs.band,
                band_label=rs.band.replace("_", " ").title(),
                band_color=_BAND_COLORS.get(rs.band, "#FF9800"),
                level=_BAND_LEVELS.get(rs.band, "MEDIUM"),
                ml_contribution=rs.ml_contribution,
                ti_contribution=rs.ti_contribution,
                heuristic_contribution=rs.heuristic_contribution,
                reasons=rs.reasons or [],
            )

        ti_resp = None
        if intel_report and "threat_intel" in intel_report:
            ti_data = intel_report["threat_intel"]
            ti_resp = ThreatIntelSummaryResponse(
                overall_verdict=ti_data.get("overall_verdict"),
                threat_count=ti_data.get("threat_count", 0),
                virustotal_malicious=ti_data.get("virustotal_malicious"),
                virustotal_suspicious=ti_data.get("virustotal_suspicious"),
                virustotal_harmless=ti_data.get("virustotal_harmless"),
                virustotal_reputation=ti_data.get("virustotal_reputation"),
                gsb_unsafe=ti_data.get("gsb_unsafe"),
                gsb_threat_type=ti_data.get("gsb_threat_type"),
                abuseipdb_confidence=ti_data.get("abuseipdb_confidence"),
                abuseipdb_country=ti_data.get("abuseipdb_country"),
                abuseipdb_is_tor=ti_data.get("abuseipdb_is_tor"),
                phishtank_match=ti_data.get("phishtank_match"),
                openphish_match=ti_data.get("openphish_match"),
                urlhaus_match=ti_data.get("urlhaus_match"),
                sources_queried=ti_data.get("sources_queried", 4),
            )
        elif analysis.threat_intel:
            ti = analysis.threat_intel
            ti_resp = ThreatIntelSummaryResponse(
                overall_verdict=ti.overall_verdict,
                threat_count=ti.threat_count,
                virustotal_malicious=ti.virustotal.malicious_count if ti.virustotal else None,
                virustotal_suspicious=ti.virustotal.suspicious_count if ti.virustotal else None,
                virustotal_harmless=ti.virustotal.harmless_count if ti.virustotal else None,
                virustotal_reputation=ti.virustotal.reputation_score if ti.virustotal else None,
                gsb_unsafe=ti.safe_browsing.is_unsafe if ti.safe_browsing else None,
                gsb_threat_type=ti.safe_browsing.threat_type if ti.safe_browsing else None,
                abuseipdb_confidence=ti.abuseipdb.abuse_confidence_score if ti.abuseipdb else None,
                abuseipdb_country=ti.abuseipdb.country_code if ti.abuseipdb else None,
                abuseipdb_is_tor=ti.abuseipdb.is_tor if ti.abuseipdb else None,
                phishtank_match=None,
                openphish_match=None,
                sources_queried=ti.sources_queried,
            )

        # Model predictions from inference result or DB
        # NOTE: the ensemble itself is also a first-class model (stored as a
        # Prediction row in _store_predictions). Keep the fresh-scan path in
        # sync with the DB-driven path so both report the same model list
        # (rf + xgb + dnn + ensemble).
        def _conf_percent(v: float | None) -> float:
            """Normalise a model confidence to the 0-100 scale the frontend
            renders as a percentage. Fresh scans carry raw P(phishing) in
            [0,1]; cached scans load the same value from the DB. Both paths
            must return the SAME scale so cached and fresh responses match
            (Task 8: "make both identical")."""
            if v is None:
                return 0.0
            return v * 100.0 if v <= 1.0 else v

        model_preds: list[ModelPredictionResponse] = []
        if prediction_result:
            for p in prediction_result.get("base_predictions", []):
                model_preds.append(ModelPredictionResponse(
                    model_name=_display_model_name(p.get("model_name", "")),
                    model_version="1.0.0",
                    verdict=p["verdict"],
                    confidence=_conf_percent(p.get("confidence")),
                    inference_time_ms=p.get("inference_time_ms"),
                ))
            if prediction_result.get("prediction"):
                model_preds.append(ModelPredictionResponse(
                    model_name=_display_model_name("ensemble"),
                    model_version="1.0.0",
                    verdict=prediction_result["prediction"],
                    confidence=_conf_percent(float(prediction_result.get("confidence", 0.5))),
                    inference_time_ms=prediction_result.get("inference_time_ms"),
                ))
        else:
            for p in getattr(analysis, "predictions", []):
                if p.model_version and p.model_version.model:
                    model_preds.append(ModelPredictionResponse(
                        model_name=_display_model_name(p.model_version.model.name),
                        model_version=p.model_version.version,
                        verdict=p.verdict,
                        confidence=_conf_percent(p.confidence),
                        inference_time_ms=p.inference_time_ms,
                    ))

        # SHAP top features
        top_shap: list[SHAPFeatureItem] = []
        if prediction_result:
            for f in prediction_result.get("top_shap_features", []):
                top_shap.append(SHAPFeatureItem(
                    feature_name=f["feature_name"],
                    shap_value=f["shap_value"],
                    abs_shap_value=f["abs_shap_value"],
                    feature_value=f.get("feature_value"),
                    rank=f["rank"],
                ))
        else:
            # Load local explanation from DB
            local_exp = next((exp for exp in getattr(analysis, "shap_explanations", []) if exp.explanation_type == "local"), None)
            if local_exp:
                for fi in getattr(local_exp, "feature_importances", []):
                    top_shap.append(SHAPFeatureItem(
                        feature_name=fi.feature_name,
                        shap_value=fi.shap_value,
                        abs_shap_value=fi.abs_shap_value,
                        feature_value=fi.feature_value,
                        rank=fi.rank,
                    ))

        from app.schemas.api_schemas import map_shap_features
        shap_features_mapped = map_shap_features(top_shap)

        # Feature vector
        feat_resp = None
        if analysis.features:
            feat_resp = FeatureVectorResponse.model_validate(
                analysis.features.to_dict()
            )

        # Populate website intelligence fields from intel_report
        website_info = intel_report.get("website_information") if intel_report else None
        ip_info = intel_report.get("ip_information") if intel_report else None
        geo_loc = intel_report.get("geographic_location") if intel_report else None
        whois_info = intel_report.get("whois") if intel_report else None
        ssl_cert = intel_report.get("ssl_certificate") if intel_report else None
        dns_recs = intel_report.get("dns_records") if intel_report else None
        http_resp = intel_report.get("http_response") if intel_report else None
        sec_analysis = intel_report.get("security_analysis") if intel_report else None
        url_stats = intel_report.get("url_statistics") if intel_report else None
        tech_detect = intel_report.get("technology_detection") if intel_report else (prediction_result.get("technology_detection") if prediction_result else None)

        ensemble_method = None
        if prediction_result:
            ensemble_method = prediction_result.get("ensemble_method")
        
        if not ensemble_method:
            try:
                from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService
                service = EnsemblePredictionService.get_instance()
                if getattr(service, "_stacking", None) is not None:
                    ensemble_method = "stacking"
                else:
                    ensemble_method = "soft_voting"
            except Exception:
                ensemble_method = "stacking"

        # Fetch trust scores and details from DB
        # Note: select is imported at module level, NOT here (to avoid UnboundLocalError)
        trust_db = await db.execute(select(TrustScore).where(TrustScore.analysis_id == analysis.id))
        t_score = trust_db.scalar_one_or_none()
        
        bus_db = await db.execute(select(BusinessInfo).where(BusinessInfo.analysis_id == analysis.id))
        b_info = bus_db.scalar_one_or_none()
        
        shop_db = await db.execute(select(ShoppingAnalysis).where(ShoppingAnalysis.analysis_id == analysis.id))
        s_info = shop_db.scalar_one_or_none()
        
        priv_db = await db.execute(select(PrivacyAnalysis).where(PrivacyAnalysis.analysis_id == analysis.id))
        p_info = priv_db.scalar_one_or_none()
        
        rev_db = await db.execute(select(ReviewSummary).where(ReviewSummary.analysis_id == analysis.id))
        r_info = rev_db.scalar_one_or_none()

        bp_db = await db.execute(select(BusinessProfile).where(BusinessProfile.analysis_id == analysis.id))
        bp_info = bp_db.scalar_one_or_none()

        crs_db = await db.execute(select(CustomerReviewSummary).where(CustomerReviewSummary.analysis_id == analysis.id))
        crs_info = crs_db.scalar_one_or_none()

        cr_db = await db.execute(select(CommunityReports).where(CommunityReports.analysis_id == analysis.id))
        cr_info = cr_db.scalar_one_or_none()

        ts_db = await db.execute(select(TechnologyStack).where(TechnologyStack.analysis_id == analysis.id))
        ts_info = ts_db.scalar_one_or_none()

        ps_db = await db.execute(select(PopularitySignals).where(PopularitySignals.analysis_id == analysis.id))
        ps_info = ps_db.scalar_one_or_none()

        wp_db = await db.execute(select(WebsiteProfile).where(WebsiteProfile.analysis_id == analysis.id))
        wp_info = wp_db.scalar_one_or_none()

        ai_intel_db = await db.execute(select(AIWebsiteIntelligence).where(AIWebsiteIntelligence.analysis_id == analysis.id))
        ai_info = ai_intel_db.scalar_one_or_none()

        # Fallback / Backwards Compatibility Check for old records
        # IMPORTANT: this path re-runs the (expensive) trust engine, so it
        # enforces the SAME hard timeout as the fresh-scan path. A slow trust
        # engine must never stall response construction, and its failure must
        # never break response building (Task 6 isolation).
        trust_engine_fallback_data = {}
        rolled_back = False
        # Capture the PK as a plain scalar: after a rollback every ORM
        # attribute access (even analysis.id) triggers an expired lazy load,
        # which crashes async scans with MissingGreenlet.
        analysis_id = analysis.id
        if not t_score or not ai_info:
            try:
                from src.services.website_intelligence.trust_analysis_service import TrustAnalysisService
                trust_service = TrustAnalysisService()
                trust_engine_fallback_data = await asyncio.wait_for(
                    trust_service.calculate_and_save_trust(
                        analysis.id,
                        analysis.url,
                        intel_report or {},
                        prediction_result or {
                            "prediction": analysis.final_verdict or "unknown",
                            "confidence": (analysis.confidence_score or 50) / 100.0 if analysis.confidence_score else 0.5,
                            "risk_score": {"score": analysis.risk_score.score if analysis.risk_score else 50}
                        },
                        db
                    ),
                    timeout=self.TRUST_FALLBACK_TIMEOUT_SECONDS,
                )
                await db.commit()
                # Reload them
                trust_db = await db.execute(select(TrustScore).where(TrustScore.analysis_id == analysis.id))
                t_score = trust_db.scalar_one_or_none()
                bus_db = await db.execute(select(BusinessInfo).where(BusinessInfo.analysis_id == analysis.id))
                b_info = bus_db.scalar_one_or_none()
                shop_db = await db.execute(select(ShoppingAnalysis).where(ShoppingAnalysis.analysis_id == analysis.id))
                s_info = shop_db.scalar_one_or_none()
                priv_db = await db.execute(select(PrivacyAnalysis).where(PrivacyAnalysis.analysis_id == analysis.id))
                p_info = priv_db.scalar_one_or_none()
                rev_db = await db.execute(select(ReviewSummary).where(ReviewSummary.analysis_id == analysis.id))
                r_info = rev_db.scalar_one_or_none()

                bp_db = await db.execute(select(BusinessProfile).where(BusinessProfile.analysis_id == analysis.id))
                bp_info = bp_db.scalar_one_or_none()
                crs_db = await db.execute(select(CustomerReviewSummary).where(CustomerReviewSummary.analysis_id == analysis.id))
                crs_info = crs_db.scalar_one_or_none()
                cr_db = await db.execute(select(CommunityReports).where(CommunityReports.analysis_id == analysis.id))
                cr_info = cr_db.scalar_one_or_none()
                ts_db = await db.execute(select(TechnologyStack).where(TechnologyStack.analysis_id == analysis.id))
                ts_info = ts_db.scalar_one_or_none()
                ps_db = await db.execute(select(PopularitySignals).where(PopularitySignals.analysis_id == analysis.id))
                ps_info = ps_db.scalar_one_or_none()
                wp_db = await db.execute(select(WebsiteProfile).where(WebsiteProfile.analysis_id == analysis.id))
                wp_info = wp_db.scalar_one_or_none()

                ai_intel_db = await db.execute(select(AIWebsiteIntelligence).where(AIWebsiteIntelligence.analysis_id == analysis.id))
                ai_info = ai_intel_db.scalar_one_or_none()
            except asyncio.TimeoutError:
                logger.warning(
                    "Trust fallback timed out after %.1fs — skipping trust enrichment",
                    self.TRUST_FALLBACK_TIMEOUT_SECONDS,
                )
                rolled_back = True
                try:
                    await db.rollback()
                except Exception:
                    pass
            except Exception as e:
                logger.warning("Failed to auto-compute trust data: %s", e)
                rolled_back = True
                try:
                    await db.rollback()
                except Exception:
                    pass

        # The trust-fallback rollback above expires every ORM object loaded
        # earlier in this async session. Accessing their attributes afterwards
        # would trigger a lazy load (async MissingGreenlet) and crash the scan.
        # Re-query them so the reads below always use fresh, attached rows.
        # Only runs when a rollback actually happened (rolled_back flag).
        if rolled_back:
            try:
                trust_db = await db.execute(select(TrustScore).where(TrustScore.analysis_id == analysis_id))
                t_score = trust_db.scalar_one_or_none()
            except Exception:
                t_score = None
            try:
                bus_db = await db.execute(select(BusinessInfo).where(BusinessInfo.analysis_id == analysis_id))
                b_info = bus_db.scalar_one_or_none()
            except Exception:
                b_info = None
            try:
                shop_db = await db.execute(select(ShoppingAnalysis).where(ShoppingAnalysis.analysis_id == analysis_id))
                s_info = shop_db.scalar_one_or_none()
            except Exception:
                s_info = None
            try:
                priv_db = await db.execute(select(PrivacyAnalysis).where(PrivacyAnalysis.analysis_id == analysis_id))
                p_info = priv_db.scalar_one_or_none()
            except Exception:
                p_info = None
            try:
                rev_db = await db.execute(select(ReviewSummary).where(ReviewSummary.analysis_id == analysis_id))
                r_info = rev_db.scalar_one_or_none()
            except Exception:
                r_info = None
            try:
                bp_db = await db.execute(select(BusinessProfile).where(BusinessProfile.analysis_id == analysis_id))
                bp_info = bp_db.scalar_one_or_none()
            except Exception:
                bp_info = None
            try:
                crs_db = await db.execute(select(CustomerReviewSummary).where(CustomerReviewSummary.analysis_id == analysis_id))
                crs_info = crs_db.scalar_one_or_none()
            except Exception:
                crs_info = None
            try:
                cr_db = await db.execute(select(CommunityReports).where(CommunityReports.analysis_id == analysis_id))
                cr_info = cr_db.scalar_one_or_none()
            except Exception:
                cr_info = None
            try:
                ts_db = await db.execute(select(TechnologyStack).where(TechnologyStack.analysis_id == analysis_id))
                ts_info = ts_db.scalar_one_or_none()
            except Exception:
                ts_info = None
            try:
                ps_db = await db.execute(select(PopularitySignals).where(PopularitySignals.analysis_id == analysis_id))
                ps_info = ps_db.scalar_one_or_none()
            except Exception:
                ps_info = None
            try:
                wp_db = await db.execute(select(WebsiteProfile).where(WebsiteProfile.analysis_id == analysis_id))
                wp_info = wp_db.scalar_one_or_none()
            except Exception:
                wp_info = None
            try:
                ai_intel_db = await db.execute(select(AIWebsiteIntelligence).where(AIWebsiteIntelligence.analysis_id == analysis_id))
                ai_info = ai_intel_db.scalar_one_or_none()
            except Exception:
                ai_info = None
            # The rollback also expired the analysis row itself; reload it (with
            # its relationships) so the response-building reads below never
            # trigger async lazy loads.
            try:
                reloaded = (await db.execute(
                    select(URLAnalysis)
                    .options(
                        selectinload(URLAnalysis.risk_score),
                        selectinload(URLAnalysis.features),
                        selectinload(URLAnalysis.threat_intel),
                        selectinload(URLAnalysis.predictions)
                        .selectinload(Prediction.model_version)
                        .selectinload(ModelVersion.model),
                        selectinload(URLAnalysis.shap_explanations)
                        .selectinload(SHAPExplanation.feature_importances),
                        selectinload(URLAnalysis.lime_explanations),
                    )
                    .where(URLAnalysis.id == analysis_id)
                )).scalar_one_or_none()
                if reloaded is not None:
                    analysis = reloaded
            except Exception as reload_exc:
                logger.warning(
                    "Failed to reload analysis row after trust fallback rollback: %s", reload_exc
                )

        overall_val_score = t_score.overall_trust if t_score else 50
        sec_val_score = t_score.security_score if t_score else 50
        shop_val_score = t_score.shopping_score if t_score else 50
        priv_val_score = t_score.privacy_score if t_score else 50
        bus_val_score = t_score.business_score if t_score else 50
        comm_val_score = t_score.community_score if t_score else 50

        # ── Determine category for risk breakdown ───────────────────
        # Import category service to get category-aware rule sets
        from src.services.category_detection.category_detection import WebsiteCategory
        detected_category = wp_info.category if wp_info else "E-commerce"
        
        # Which categories are e-commerce-like (expect shopping penalties)
        SHOPPING_CATEGORIES = {
            WebsiteCategory.E_COMMERCE.value,
            WebsiteCategory.MARKETPLACE.value,
        }
        # Categories where refund/return policies are expected
        REFUND_CATEGORIES = {
            WebsiteCategory.E_COMMERCE.value,
            WebsiteCategory.MARKETPLACE.value,
            WebsiteCategory.TRAVEL.value,
            WebsiteCategory.GAMING.value,
        }
        # Categories where tracking is expected (reduced privacy penalty)
        TRACKING_TOLERANT_CATEGORIES = {
            WebsiteCategory.SOCIAL_MEDIA.value,
            WebsiteCategory.NEWS.value,
            WebsiteCategory.STREAMING.value,
            WebsiteCategory.SEARCH_ENGINE.value,
            WebsiteCategory.BLOG.value,
        }
        # Categories where WHOIS privacy is normal
        WHOIS_PRIVACY_NORMAL_CATEGORIES = {
            WebsiteCategory.SEARCH_ENGINE.value,
            WebsiteCategory.STREAMING.value,
            WebsiteCategory.SOCIAL_MEDIA.value,
            WebsiteCategory.DEVELOPER_PLATFORM.value,
            WebsiteCategory.CLOUD_PROVIDER.value,
            WebsiteCategory.NEWS.value,
            WebsiteCategory.BANK.value,
            WebsiteCategory.PAYMENT_GATEWAY.value,
        }
        
        is_ecommerce_like = detected_category in SHOPPING_CATEGORIES
        is_refund_expected = detected_category in REFUND_CATEGORIES
        is_tracking_tolerant = detected_category in TRACKING_TOLERANT_CATEGORIES
        is_whois_privacy_normal = detected_category in WHOIS_PRIVACY_NORMAL_CATEGORIES

        # Build recommendations and warnings (category-aware)
        rec_list = []
        warn_list = []
        if b_info:
            if b_info.owner_hidden:
                if is_whois_privacy_normal:
                    rec_list.append("WHOIS privacy is standard practice for this category.")
                else:
                    warn_list.append("WHOIS privacy locks hide details of the true domain owner.")
            if not b_info.company_exists:
                warn_list.append("No active company registration address or phone number matches found.")
            else:
                rec_list.append("Company physical registry references identified on domain.")
        if p_info:
            if not p_info.privacy_policy_exists:
                warn_list.append("No privacy statement found on this website.")
            if p_info.trackers_count > 5:
                if is_tracking_tolerant:
                    rec_list.append(f"Tracking scripts ({p_info.trackers_count} detected) are standard for {detected_category.lower()}.")
                else:
                    warn_list.append(f"Detected {p_info.trackers_count} tracking cookies/scripts.")
        if s_info:
            if not s_info.refund_policy_exists:
                if is_refund_expected and is_ecommerce_like:
                    warn_list.append("No clear refund policy links found.")
                else:
                    rec_list.append("Refund policy not expected for " + detected_category.lower() + " websites.")
            if s_info.payment_methods and s_info.payment_methods.get("crypto"):
                warn_list.append("Crypto payments accepted alongside missing refund policies.")

        review_sum_dict = {}
        if r_info:
            review_sum_dict = {
                "google": {"score": r_info.google_reviews_score, "total": r_info.total_reviews // 2},
                "trustpilot": {"score": r_info.trustpilot_score, "total": r_info.total_reviews // 2},
                "reddit_sentiment": r_info.reddit_sentiment
            }

        # Dynamic Typosquatting Brand Impersonation Service call
        from src.services.brand_detection.brand_detection import BrandImpersonationService
        brand_res = BrandImpersonationService().detect_impersonation(analysis.url)

        # Privacy Grade computation
        priv_grade = "F"
        if priv_val_score >= 90: priv_grade = "A"
        elif priv_val_score >= 80: priv_grade = "B"
        elif priv_val_score >= 70: priv_grade = "C"
        elif priv_val_score >= 60: priv_grade = "D"

        # Buying Recommendation (category-aware)
        # Non-ecommerce sites never get buying verdicts
        if not is_ecommerce_like:
            buying_verdict = "N/A (not a shopping site)"
        elif shop_val_score >= 85 and overall_val_score >= 80:
            buying_verdict = "Safe to Buy"
        elif shop_val_score >= 50:
            buying_verdict = "Proceed Carefully"
        else:
            buying_verdict = "Avoid Buying"

        # ── Use category rules already computed above ────────────────
        # Note: detected_category, is_ecommerce_like, is_refund_expected,
        # is_tracking_tolerant, is_whois_privacy_normal are all already
        # defined in the warnings section above.

        # Point risk breakdowns (category-aware)
        risk_breakdown_list = []
        if bp_info and bp_info.owner_hidden:
            if is_whois_privacy_normal:
                risk_breakdown_list.append("+0 WHOIS Privacy (standard for " + detected_category.lower() + ")")
            else:
                risk_breakdown_list.append("+25 Redacted WHOIS Registry Details")
        if s_info and not s_info.refund_policy_exists:
            if is_refund_expected and is_ecommerce_like:
                risk_breakdown_list.append("+20 Missing Refund/Return Page Statements")
            else:
                risk_breakdown_list.append("+0 Refund Policy N/A (not required for " + detected_category.lower() + ")")
        if brand_res and brand_res.get("impersonation_detected"):
            risk_breakdown_list.append(f"+15 High Brand Typosquatting Similarity ({brand_res['similarity_percent']}%)")
        if p_info and p_info.privacy_score < 70:
            if is_tracking_tolerant:
                risk_breakdown_list.append("+0 Tracking scripts (standard for " + detected_category.lower() + ")")
            else:
                risk_breakdown_list.append("+10 Heavy Cookies Tracker Pixel Load")
        if cr_info and cr_info.total_reports > 0:
            risk_breakdown_list.append("+5 Community Safety Warnings Filed")
        if not risk_breakdown_list:
            risk_breakdown_list.append("+0 Clean domain structure indicators")

        # Technology Stack & Popularity Maps
        tech_stack_dict = ts_info.frameworks if ts_info else (wp_info.technology_stack if wp_info else None)
        popularity_dict = {
            "popularity_score": ps_info.popularity_score,
            "market_presence": ps_info.market_presence,
            "traffic_confidence": ps_info.traffic_confidence,
            "brand_recognition": ps_info.brand_recognition
        } if ps_info else {
            "popularity_score": 30,
            "market_presence": "Low",
            "traffic_confidence": "Low Traffic",
            "brand_recognition": 15.0
        }
        business_profile_dict = {
            "company_name": bp_info.company_name,
            "business_address": bp_info.business_address,
            "phone_number": bp_info.phone_number,
            "email": bp_info.email,
            "vat_gst": bp_info.vat_gst,
            "owner_hidden": bp_info.owner_hidden,
            "transparency_score": bp_info.transparency_score
        } if bp_info else {
            "company_name": wp_info.website_name if wp_info else None,
            "business_address": b_info.business_address if b_info else None,
            "phone_number": b_info.business_phone if b_info else None,
            "email": b_info.business_email if b_info else None,
            "vat_gst": None,
            "owner_hidden": b_info.owner_hidden if b_info else True,
            "transparency_score": b_info.business_score if b_info else 50
        }

        # Extract trust evaluation data from prediction result or fallback
        # prediction_result is used for fresh scans (has merged trust data)
        # trust_engine_fallback_data is used for historical/cached records
        if isinstance(prediction_result, dict) and prediction_result.get("evidence"):
            trust_engine_result = prediction_result
        elif isinstance(trust_engine_fallback_data, dict) and trust_engine_fallback_data.get("evidence"):
            trust_engine_result = trust_engine_fallback_data
        else:
            trust_engine_result = None

        lime_reasons = []
        local_lime = next((exp for exp in getattr(analysis, "lime_explanations", [])), None)
        if local_lime:
            lime_reasons = local_lime.reasons or []

        return AnalysisResponse(
            analysis_id=analysis.id,
            url=analysis.url,
            status=analysis.status,
            final_verdict=analysis.final_verdict,
            confidence_score=confidence_val,
            risk_score=risk_resp,
            threat_intel=ti_resp,
            model_predictions=model_preds,
            top_shap_features=top_shap,
            shap_features=shap_features_mapped,
            features=feat_resp,
            processing_time_ms=analysis.processing_time_ms,
            is_cached=is_cached,
            submitted_at=analysis.submitted_at,
            completed_at=analysis.completed_at,
            ensemble_method=ensemble_method,
            lime_explanation=lime_reasons,
            technology_detection=tech_detect,
            website_information=website_info,
            ip_information=ip_info,
            geographic_location=geo_loc,
            whois=whois_info,
            ssl_certificate=ssl_cert,
            dns_records=dns_recs,
            http_response=http_resp,
            security_analysis=sec_analysis,
            url_statistics=url_stats,
            
            # Trust scores mapping
            overall_trust=overall_val_score,
            overallTrust=overall_val_score,
            security_score=sec_val_score,
            securityScore=sec_val_score,
            shopping_score=shop_val_score,
            shoppingScore=shop_val_score,
            privacy_score=priv_val_score,
            privacyScore=priv_val_score,
            business_score=bus_val_score,
            businessScore=bus_val_score,
            community_score=comm_val_score,
            communityScore=comm_val_score,
            review_summary=review_sum_dict,
            reviewSummary=review_sum_dict,
            recommendations=rec_list,
            warnings=warn_list,
            trust_breakdown={
                "security": sec_val_score,
                "business": bus_val_score,
                "shopping": shop_val_score,
                "privacy": priv_val_score,
                "community": comm_val_score,
            },
            trustBreakdown={
                "security": sec_val_score,
                "business": bus_val_score,
                "shopping": shop_val_score,
                "privacy": priv_val_score,
                "community": comm_val_score,
            },

            # Trust Engine modular extensions
            category=wp_info.category if wp_info else "E-commerce",
            privacy_grade=priv_grade,
            privacyGrade=priv_grade,
            brand_impersonation=brand_res,
            brandImpersonation=brand_res,
            buying_recommendation=buying_verdict,
            buyingRecommendation=buying_verdict,
            transparency_score=business_profile_dict["transparency_score"],
            transparencyScore=business_profile_dict["transparency_score"],
            risk_breakdown=risk_breakdown_list,
            riskBreakdown=risk_breakdown_list,
            technology_stack=tech_stack_dict,
            technologyStack=tech_stack_dict,
            popularity=popularity_dict,
            business_profile=business_profile_dict,
            businessProfile=business_profile_dict,

            # AI Website Intelligence Modules
            understanding=ai_info.understanding if ai_info else None,
            buying_advisor=ai_info.buying_advisor if ai_info else None,
            fake_store=ai_info.fake_store if ai_info else None,
            scam_patterns=ai_info.scam_patterns if ai_info else None,
            content_analysis=ai_info.content_analysis if ai_info else None,
            contact_verification=ai_info.contact_verification if ai_info else None,
            product_analysis=ai_info.product_analysis if ai_info else None,
            confidence_engine=ai_info.confidence_engine if ai_info else None,
            trust_timeline=ai_info.trust_timeline if ai_info else None,
            # Enhanced Trust Evaluation Fields
            evidence=trust_engine_result.get("evidence", []) if trust_engine_result else None,
            evidence_confidence=trust_engine_result.get("evidence_confidence", "low") if trust_engine_result else None,
            security_grade=trust_engine_result.get("security_grade", "F") if trust_engine_result else None,
            executive_summary=trust_engine_result.get("executive_summary", "Analysis completed.") if trust_engine_result else None,
            overall_risk_score=trust_engine_result.get("overall_risk_score", 100 - overall_val_score) if trust_engine_result else None,
            popularity_score=trust_engine_result.get("popularity_score") if trust_engine_result else None,
            threat_intel_score=trust_engine_result.get("threat_intel_score") if trust_engine_result else None,
            ai_prediction_score=trust_engine_result.get("ai_prediction_score") if trust_engine_result else None,
            trust_evaluation=trust_engine_result.get("trust_evaluation") if trust_engine_result else None,
        )

    @staticmethod
    def _normalise_url(url: str) -> str:
        """Normalise URL for deduplication (lowercase scheme+host, strip fragment)."""
        try:
            from urllib.parse import urlparse, urlunparse, unquote
            import unicodedata
            url_str = url.strip()
            if not url_str.lower().startswith(("http://", "https://")):
                url_str = "https://" + url_str
            url_str = unicodedata.normalize("NFC", unquote(url_str))
            p = urlparse(url_str)
            path = p.path.rstrip("/") if len(p.path) > 1 else p.path
            return urlunparse((p.scheme.lower(), p.netloc.lower(), path, p.params, p.query, ""))
        except Exception:
            return url

    @staticmethod
    def _hash_url(url: str) -> str:
        """SHA-256 of the normalised URL string."""
        return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _hostname(url: str) -> str:
    """Extract the lowercase hostname from a URL (or bare domain)."""
    try:
        from urllib.parse import urlparse
        return (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
    except Exception:
        return url.lower().strip()


def _display_model_name(raw: str) -> str:
    """Map any model identifier variant to a stable, frontend-safe display name.

    Fresh scans carry the ML loader keys ("rf"/"xgb"/"dnn" + "ensemble"),
    while cached scans carry the DB model.name (e.g. "GPT-OSS random_forest").
    Both paths must render the SAME label so cached and fresh responses are
    identical. The labels are deliberately chosen to substring-match the
    frontend ModelConfidence component ("Ensemble" matches key "ensemble";
    "Ensemble Model" would NOT match anything and break the card).
    """
    key = (raw or "").strip().lower()
    if key.startswith("gpt-oss "):
        key = key[len("gpt-oss "):].strip()
    return {
        "rf": "Random Forest",
        "random_forest": "Random Forest",
        "xgb": "XGBoost",
        "xgboost": "XGBoost",
        "dnn": "Deep Neural Network",
        "deep neural network": "Deep Neural Network",
        "ensemble": "Ensemble",
    }.get(key, raw or "Unknown")


_BAND_COLORS: dict[str, str] = {
    "safe":        "#4CAF50",
    "low_risk":    "#8BC34A",
    "medium_risk": "#FF9800",
    "high_risk":   "#F44336",
}

# Map risk bands to the standard severity levels used across the platform.
_BAND_LEVELS: dict[str, str] = {
    "safe":        "LOW",
    "low_risk":    "MEDIUM",
    "medium_risk": "HIGH",
    "high_risk":   "CRITICAL",
}

async def compute_shap_background_task(
    analysis_id: uuid.UUID,
) -> None:
    """FastAPI background task to calculate and store local SHAP explanations."""
    from src.services.website_intelligence.cache_manager import CacheManager
    cache = CacheManager()
    
    # Check if already completed or running
    cached_status = cache.get("shap_status", str(analysis_id))
    if cached_status in ("completed", "running"):
        logger.info("SHAP background task skipped because status is %s for analysis %s", cached_status, analysis_id)
        return
        
    try:
        import asyncio
        from sqlalchemy.orm import selectinload
        from app.db.session import AsyncSessionFactory
        from app.models.analysis import URLAnalysis, URLFeatures
        from app.models.threat_intel import ThreatIntelligenceReport
        from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService
        from datetime import datetime, timezone
        
        logger.info("Background SHAP explanation execution started for analysis %s", analysis_id)
        cache.set(
            "shap_status",
            str(analysis_id),
            {"status": "running", "started_at": datetime.now(timezone.utc).isoformat()}
        )
        
        async with AsyncSessionFactory() as db:
            # 1. Load analysis and features
            an_res = await db.execute(select(URLAnalysis).where(URLAnalysis.id == analysis_id))
            analysis = an_res.scalar_one_or_none()
            if not analysis:
                logger.warning("Analysis %s not found for background SHAP", analysis_id)
                cache.set("shap_status", str(analysis_id), "failed")
                return
                
            feat_res = await db.execute(select(URLFeatures).where(URLFeatures.analysis_id == analysis_id))
            url_feat = feat_res.scalar_one_or_none()
            features_dict = url_feat.to_dict() if url_feat else {}
            features_dict["url"] = analysis.url
            
            # 2. Load threat intelligence
            ti_res = await db.execute(
                select(ThreatIntelligenceReport)
                .options(
                    selectinload(ThreatIntelligenceReport.virustotal),
                    selectinload(ThreatIntelligenceReport.safe_browsing),
                    selectinload(ThreatIntelligenceReport.abuseipdb),
                )
                .where(ThreatIntelligenceReport.analysis_id == analysis_id)
            )
            ti = ti_res.scalar_one_or_none()
            ti_data = {}
            if ti:
                if ti.virustotal:
                    ti_data.update({
                        "vt_malicious_count": ti.virustotal.malicious_count,
                        "vt_suspicious_count": ti.virustotal.suspicious_count,
                        "vt_harmless_count": ti.virustotal.harmless_count,
                        "vt_reputation_score": ti.virustotal.reputation_score,
                    })
                if ti.safe_browsing:
                    ti_data.update({
                        "gsb_is_unsafe": int(ti.safe_browsing.is_unsafe),
                        "gsb_threat_type": ti.safe_browsing.threat_type,
                    })
                if ti.abuseipdb:
                    ti_data.update({
                        "abuseipdb_confidence_score": ti.abuseipdb.abuse_confidence_score,
                    })
            
            # 3. Run inference with SHAP enabled (enforce 10s maximum timeout)
            service = EnsemblePredictionService.get_instance()
            try:
                result = await asyncio.wait_for(
                    asyncio.to_thread(service.predict, features_dict, ti_data, features_dict, True),
                    timeout=10.0
                )
                prediction_result = result.to_dict()
                
                # 4. Save SHAP explanation
                service_instance = AnalysisService()
                await service_instance._store_shap(analysis_id, prediction_result, db)
                await db.commit()
                
                cache.set("shap_status", str(analysis_id), "completed")
                logger.info("Background SHAP explanation completed for analysis %s", analysis_id)
            except Exception as e:
                logger.error("SHAP calculation timed out or failed for %s: %s", analysis_id, e)
                cache.set("shap_status", str(analysis_id), "failed")
                raise e
    except Exception as exc:
        logger.exception("Failed background SHAP execution for analysis %s", analysis_id)
        cache.set("shap_status", str(analysis_id), "failed")

