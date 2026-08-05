"""
PhishGuard – ML Inference Service
===================================
Standalone FastAPI service exposing the ensemble prediction engine over HTTP.

Runs in its own container (``phishguard-ml``) so CPU-heavy inference scales
independently of the API tier, and the API image stays small and fast to
deploy. The API backend calls this service when ``PHISHGUARD_ML_SERVICE_URL``
is configured and transparently falls back to in-process inference when the
service is unreachable (graceful degradation — never fail closed).

Endpoints:
  GET  /health        – liveness probe + loaded-model summary
  GET  /models        – loaded base models + ensemble method + threshold
  POST /predict       – feature dict → full PredictionResult JSON
  POST /predict/batch – list of feature dicts → list of results

Run locally (from the phishguard repo root, where ``models/`` lives):
    python -m uvicorn ml.service.main:app --port 8001
"""

from __future__ import annotations

import json
import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

# Make the repo root importable so ``ml.*`` and ``models/`` resolve.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ml_service")

MODELS_DIR = PROJECT_ROOT / "models"


# ---------------------------------------------------------------------------
# Service lifecycle
# ---------------------------------------------------------------------------

def _load_threshold() -> float:
    """Load the F1-optimal decision threshold, defaulting to 0.5."""
    try:
        path = MODELS_DIR / "ensemble" / "optimal_threshold.json"
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            value = data.get("optimal_threshold_f1")
            if isinstance(value, (int, float)):
                return float(value)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Could not load optimal threshold: %s", exc)
    return 0.5


_service: EnsemblePredictionService | None = None


def get_service() -> EnsemblePredictionService:
    """Lazily construct and warm the ensemble prediction service."""
    global _service
    if _service is None:
        svc = EnsemblePredictionService(threshold=_load_threshold())
        svc._load_all_models()
        _service = svc
        logger.info(
            "Ensemble service ready: models=%s threshold=%.3f",
            sorted(EnsemblePredictionService._loader._cache.keys())
            if EnsemblePredictionService._loader is not None else [],
            svc.threshold,
        )
    return _service


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("ML inference service starting (threshold=%.3f)", _load_threshold())
    get_service()  # warm up before accepting traffic
    yield
    logger.info("ML inference service shutting down")


app = FastAPI(
    title="PhishGuard ML Inference Service",
    version="1.0.0",
    description="Ensemble phishing-detection inference (RF + XGBoost + DNN + stacking).",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class PredictRequest(BaseModel):
    features: dict[str, Any] = Field(..., description="Feature dict {feature_name: value}.")
    threat_intel: dict[str, Any] = Field(default_factory=dict)
    raw_features: dict[str, Any] = Field(default_factory=dict)
    compute_shap: bool = True


class BatchPredictRequest(BaseModel):
    items: list[PredictRequest]


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
def health() -> dict[str, Any]:
    svc = get_service()
    return {
        "status": "healthy",
        "service": "phishguard-ml",
        "loaded_models": sorted(
            EnsemblePredictionService._loader._cache.keys()
            if EnsemblePredictionService._loader is not None else []
        ),
        "threshold": svc.threshold,
    }


@app.get("/models")
def models_info() -> dict[str, Any]:
    svc = get_service()
    loader = EnsemblePredictionService._loader
    models: dict[str, dict[str, Any]] = {}
    if loader is not None:
        for name, loaded in loader._cache.items():
            models[name] = {
                "model_type": loaded.model_type,
                "version": loaded.version,
                "file_path": loaded.file_path,
            }
    return {
        "models": models,
        "ensemble_method": (
            "stacking" if EnsemblePredictionService._stacking is not None else "soft_voting"
        ),
        "threshold": svc.threshold,
    }


@app.post("/predict")
def predict(req: PredictRequest) -> dict[str, Any]:
    try:
        result = get_service().predict(
            feature_vector=req.features,
            threat_intel=req.threat_intel,
            raw_features=req.raw_features or req.features,
            compute_shap=req.compute_shap,
        )
        return result.to_dict()
    except Exception as exc:
        logger.exception("Prediction failed")
        raise HTTPException(status_code=500, detail=f"Prediction failed: {exc}")


@app.post("/predict/batch")
def predict_batch(req: BatchPredictRequest) -> list[dict[str, Any]]:
    try:
        service = get_service()
        results = []
        for item in req.items:
            r = service.predict(
                feature_vector=item.features,
                threat_intel=item.threat_intel,
                raw_features=item.raw_features or item.features,
                compute_shap=item.compute_shap,
            )
            results.append(r.to_dict())
        return results
    except Exception as exc:
        logger.exception("Batch prediction failed")
        raise HTTPException(status_code=500, detail=f"Batch prediction failed: {exc}")


if __name__ == "__main__":  # pragma: no cover
    uvicorn.run(app, host="0.0.0.0", port=8001)
