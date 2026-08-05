"""
PhishGuard – ML Service Client
================================
Routes inference to the dedicated ``phishguard-ml`` service when configured
(``PHISHGUARD_ML_SERVICE_URL``) and transparently falls back to the in-process
ensemble when the remote service is unreachable or misbehaves.

Design decisions:
  - The remote endpoint returns the exact same JSON shape as the in-process
    ``PredictionResult.to_dict()``, so callers cannot tell the difference.
  - Failure policy: never fail closed. Any network error, timeout, or non-2xx
    response degrades to in-process inference (the pre-phase-3 behaviour).
  - A short connection timeout keeps latency bounded when the ML service is
    down; a generous read timeout allows slow SHAP computation.
  - httpx.AsyncClient is shared per-event-loop; we use ``asyncio.to_thread``
    for the in-process fallback so the event loop is never blocked.

Usage (async):
    from app.services.ml_client import run_prediction
    result = await run_prediction(features, ti_data, compute_shap=True)
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

_ML_SERVICE_URL = (settings.ML_SERVICE_URL or "").rstrip("/") if hasattr(settings, "ML_SERVICE_URL") else ""


async def run_prediction(
    features: dict[str, Any],
    threat_intel: dict[str, Any] | None = None,
    compute_shap: bool = True,
) -> dict[str, Any]:
    """
    Run ensemble inference, preferring the remote ML service.

    Results are cached in Redis (keyed by URL hash) so repeat scans of the
    same URL skip inference entirely for the cache TTL.

    Args:
        features:     Feature dict {feature_name: value}.
        threat_intel: Threat intelligence dict for risk scoring.
        compute_shap: Compute local SHAP explanation.

    Returns:
        PredictionResult dict (same shape from remote and in-process paths).
    """
    cache_key = _prediction_cache_key(features, compute_shap)
    if cache_key is not None:
        from app.core.cache import get_cache
        cached = await get_cache().get("ml_prediction", cache_key)
        if cached is not None:
            return cached

    if _ML_SERVICE_URL:
        try:
            result = await _remote_predict(features, threat_intel or {}, compute_shap)
        except Exception as exc:
            logger.warning(
                "ML service unreachable (%s) — falling back to in-process inference",
                exc,
            )
            result = await _local_predict(features, threat_intel or {}, compute_shap)
    else:
        result = await _local_predict(features, threat_intel or {}, compute_shap)

    if cache_key is not None:
        from app.core.cache import get_cache
        await get_cache().set(
            "ml_prediction", result,
            int(settings.ML_PREDICTION_CACHE_TTL_SECONDS), cache_key,
        )
    return result


def _prediction_cache_key(
    features: dict[str, Any], compute_shap: bool
) -> str | None:
    """Build a stable cache key from the URL (or the feature dict)."""
    import hashlib
    import json

    url = features.get("url") if isinstance(features, dict) else None
    if url:
        digest = hashlib.sha256(str(url).encode("utf-8")).hexdigest()
    else:
        try:
            digest = hashlib.sha256(
                json.dumps(features, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()
        except Exception:
            return None
    return f"{digest[:32]}:{1 if compute_shap else 0}"


async def _remote_predict(
    features: dict[str, Any],
    threat_intel: dict[str, Any],
    compute_shap: bool,
) -> dict[str, Any]:
    """Call the remote ML service /predict endpoint."""
    import httpx

    payload = {
        "features": features,
        "threat_intel": threat_intel,
        "raw_features": features,
        "compute_shap": compute_shap,
    }
    async with httpx.AsyncClient(timeout=httpx.Timeout(connect=2.0, read=60.0)) as client:
        resp = await client.post(f"{_ML_SERVICE_URL}/predict", json=payload)
        resp.raise_for_status()
        return resp.json()


async def _local_predict(
    features: dict[str, Any],
    threat_intel: dict[str, Any],
    compute_shap: bool,
) -> dict[str, Any]:
    """Run the in-process ensemble prediction in a worker thread."""
    import sys
    from pathlib import Path

    project_root = Path(__file__).resolve().parents[3]
    if str(project_root) not in sys.path:
        sys.path.append(str(project_root))

    from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService

    service = EnsemblePredictionService.get_instance()
    result = await asyncio.to_thread(
        service.predict, features, threat_intel, features, compute_shap
    )
    return result.to_dict()
