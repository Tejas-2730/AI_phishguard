"""
PhishGuard – Ensemble Prediction Service
==========================================
Production inference service that:
  1. Accepts a preprocessed feature vector
  2. Runs RF, XGBoost, and DNN in parallel (ThreadPoolExecutor)
  3. Combines predictions via soft voting + stacking
  4. Computes SHAP local explanation for the best model
  5. Computes risk score
  6. Returns a complete PredictionResult in < 200 ms (offline features)

Architecture decisions:
  - ThreadPoolExecutor for parallel inference: RF and XGBoost release the GIL
    via numpy matrix ops; DNN releases it via TensorFlow's C++ backend.
    True parallelism is achieved for all three models simultaneously.
  - Model instances are loaded once at service startup (preload_models()) and
    cached as class-level attributes. This avoids per-request disk I/O.
  - SHAP is computed only for the highest-confidence model (not all three)
    to keep latency under 200 ms. Full SHAP for all models is computed
    asynchronously by a Celery background task for storage in the DB.
  - Stacking is tried first; if the meta-learner is not loaded, soft voting
    is used as a fallback. This lets the service start before stacking training
    is complete.
  - FeatureVector is accepted as either a dict or numpy array.
    Dict → align to feature_names list → array. This decouples the API
    schema from the ML feature ordering.
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from ml.ensemble.base_models.model_loader import BaseModelLoader, ModelLoadError
from ml.ensemble.voting.soft_voting import WeightedVotingEnsemble
from ml.ensemble.stacking.stacking_ensemble import StackingEnsemble
from ml.ensemble.risk_scoring.risk_scorer import RiskScorer, RiskScoreResult

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------

@dataclass
class BaseModelPrediction:
    model_name: str
    verdict: str                      # phishing | legitimate
    confidence: float                 # P(phishing)
    inference_time_ms: float


@dataclass
class PredictionResult:
    """Complete ensemble prediction output returned to the FastAPI layer."""
    prediction: str                   # "phishing" | "legitimate"
    confidence: float                 # ensemble P(phishing) in [0, 1]
    risk_score: RiskScoreResult
    base_predictions: list[BaseModelPrediction] = field(default_factory=list)
    ensemble_method: str = "stacking"
    top_shap_features: list[dict[str, Any]] = field(default_factory=list)
    inference_time_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "prediction":      self.prediction,
            "confidence":      round(self.confidence, 4),
            "risk_score":      self.risk_score.to_dict(),
            "base_predictions": [
                {
                    "model_name":       p.model_name,
                    "verdict":          p.verdict,
                    "confidence":       round(p.confidence, 4),
                    "inference_time_ms": round(p.inference_time_ms, 2),
                }
                for p in self.base_predictions
            ],
            "ensemble_method":  self.ensemble_method,
            "top_shap_features": self.top_shap_features[:10],
            "inference_time_ms": round(self.inference_time_ms, 2),
        }


# ---------------------------------------------------------------------------
# Prediction Service
# ---------------------------------------------------------------------------

class EnsemblePredictionService:
    """
    Production ensemble inference service.

    Class-level caches mean all FastAPI workers in the same process share
    the same model instances (loaded once per process via preload_models()).

    Usage:
        service = EnsemblePredictionService.get_instance()
        result  = service.predict(feature_dict, threat_intel_dict)
    """

    _instance: "EnsemblePredictionService | None" = None
    _loader: BaseModelLoader | None = None
    _voting:  WeightedVotingEnsemble | None = None
    _stacking: StackingEnsemble | None = None
    _scorer:  RiskScorer | None = None
    _feature_names: list[str] = []

    def __init__(
        self,
        rf_path:          str = "models/random_forest/rf_model.joblib",
        xgb_path:         str = "models/xgboost/xgb_model.joblib",
        dnn_path:         str = "models/dnn/dnn_best.keras",
        dnn_scaler_path:  str = "models/dnn/dnn_scaler.joblib",
        rf_prep_dir:      str = "models/random_forest/preprocessor",
        xgb_prep_dir:     str = "models/xgboost/preprocessor",
        stacking_dir:     str = "models/ensemble",
        feature_names_path: str = "models/feature_names.joblib",
        threshold:        float = 0.5,
    ) -> None:
        project_root = Path(__file__).resolve().parents[3]
        
        def resolve_path(p: str | Path) -> str:
            path = Path(p)
            if not path.is_absolute():
                return str(project_root / path)
            return str(path)

        self.threshold = threshold
        self._loader_args = {
            "rf_path":         resolve_path(rf_path),
            "xgb_path":        resolve_path(xgb_path),
            "dnn_path":        resolve_path(dnn_path),
            "dnn_scaler_path": resolve_path(dnn_scaler_path),
            "rf_preprocessor_dir":  resolve_path(rf_prep_dir),
            "xgb_preprocessor_dir": resolve_path(xgb_prep_dir),
        }
        self._stacking_dir     = Path(resolve_path(stacking_dir))
        self._feature_names_p  = Path(resolve_path(feature_names_path))

    # ── Singleton / factory ───────────────────────────────────────────────

    @classmethod
    def get_instance(cls) -> "EnsemblePredictionService":
        if cls._instance is None:
            cls._instance = cls()
            cls._instance._load_all_models()
        return cls._instance

    @classmethod
    def preload_models(cls) -> None:
        """Called at application startup to warm up all models."""
        cls.get_instance()
        logger.info("Ensemble prediction service: all models preloaded")

    def get_loaded_model(self, name: str) -> Any:
        """Public getter to retrieve a preloaded model container."""
        if self._loader is None:
            return None
        return self._loader._cache.get(name)

    # ── Public prediction API ─────────────────────────────────────────────

    def predict(
        self,
        feature_vector: dict[str, Any] | np.ndarray,
        threat_intel:   dict[str, Any] | None = None,
        raw_features:   dict[str, Any] | None = None,
        compute_shap:   bool = True,
    ) -> PredictionResult:
        """
        Run ensemble inference on a single URL's feature vector.

        Args:
            feature_vector: Either a dict {feature_name: value} or a
                            pre-ordered (n_features,) numpy array.
            threat_intel:   Dict of threat intelligence values (for risk scoring).
            raw_features:   Dict of raw feature values (for heuristic scoring).
            compute_shap:   Compute local SHAP explanation for the best model.

        Returns:
            PredictionResult with prediction, confidence, risk score, SHAP.
        """
        t0 = time.monotonic()

        if EnsemblePredictionService._loader is None:
            self._load_all_models()

        # Ensure numpy array
        X = self._to_array(feature_vector)    # shape (1, n_features)

        # ── Parallel base model inference ──────────────────────────────────
        base_preds = self._run_base_models(X)

        # ── Ensemble combination ───────────────────────────────────────────
        probs_map = {name: np.array([p.confidence]) for name, p in base_preds.items()}
        method, ensemble_prob = self._combine(probs_map, X)

        # ── Binary decision ────────────────────────────────────────────────
        prediction = "phishing" if ensemble_prob >= self.threshold else "legitimate"
        confidence = float(ensemble_prob)

        # ── Risk score ─────────────────────────────────────────────────────
        scorer = EnsemblePredictionService._scorer or RiskScorer()
        risk = scorer.compute(
            ensemble_prob=confidence,
            threat_intel=threat_intel or {},
            features=raw_features or (feature_vector if isinstance(feature_vector, dict) else {}),
        )

        # ── SHAP local explanation ─────────────────────────────────────────
        top_shap: list[dict[str, Any]] = []
        if compute_shap:
            top_shap = self._quick_shap(X, probs_map)

        elapsed_ms = (time.monotonic() - t0) * 1000

        return PredictionResult(
            prediction=prediction,
            confidence=confidence,
            risk_score=risk,
            base_predictions=[
                BaseModelPrediction(
                    model_name=name,
                    verdict="phishing" if p.confidence >= self.threshold else "legitimate",
                    confidence=p.confidence,
                    inference_time_ms=p.inference_time_ms,
                )
                for name, p in base_preds.items()
            ],
            ensemble_method=method,
            top_shap_features=top_shap,
            inference_time_ms=elapsed_ms,
        )

    def predict_batch(
        self,
        feature_vectors: list[dict[str, Any] | np.ndarray],
        threat_intel_list: list[dict[str, Any]] | None = None,
    ) -> list[PredictionResult]:
        """Run prediction on a batch of feature vectors."""
        ti_list = threat_intel_list or [{}] * len(feature_vectors)
        return [
            self.predict(fv, ti, compute_shap=False)
            for fv, ti in zip(feature_vectors, ti_list)
        ]

    # ── Private methods ───────────────────────────────────────────────────

    def _load_all_models(self) -> None:
        """Load all models into class-level cache."""
        logger.info("Loading ensemble models …")
        t0 = time.monotonic()

        # Base model loader
        EnsemblePredictionService._loader = BaseModelLoader(**self._loader_args)
        EnsemblePredictionService._loader.load_all(skip_missing=True)

        # Feature names
        if self._feature_names_p.exists():
            import joblib
            EnsemblePredictionService._feature_names = joblib.load(self._feature_names_p)
        else:
            # Fallback: use ML_FEATURE_COLUMNS from feature schemas
            try:
                from backend.app.features.schemas.feature_schemas import ML_FEATURE_COLUMNS
                EnsemblePredictionService._feature_names = ML_FEATURE_COLUMNS
            except ImportError:
                EnsemblePredictionService._feature_names = []

        # Voting ensemble
        EnsemblePredictionService._voting = WeightedVotingEnsemble(threshold=self.threshold)

        # Stacking ensemble (optional – may not exist yet)
        meta_path = self._stacking_dir / "meta_learner.joblib"
        if meta_path.exists():
            try:
                EnsemblePredictionService._stacking = StackingEnsemble.load(
                    self._stacking_dir, threshold=self.threshold
                )
                logger.info("Stacking meta-learner loaded")
            except Exception as exc:
                logger.warning("Stacking load failed – falling back to voting: %s", exc)

        EnsemblePredictionService._scorer = RiskScorer()
        logger.info("Models loaded in %.1fs", time.monotonic() - t0)

    def _run_base_models(
        self, X: np.ndarray
    ) -> dict[str, "BaseModelPrediction"]:
        """Run all loaded base models in parallel threads."""
        loader = EnsemblePredictionService._loader
        if loader is None:
            raise ModelLoadError("Models not loaded")

        results: dict[str, BaseModelPrediction] = {}

        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {}
            for name, loaded in loader._cache.items():
                fut = executor.submit(self._infer_one, loaded, X)
                futures[fut] = name

            for fut in as_completed(futures):
                name = futures[fut]
                try:
                    prob, ms = fut.result()
                    results[name] = BaseModelPrediction(
                        model_name=loaded.name if (loaded := loader._cache.get(name)) else name,
                        verdict="phishing" if prob >= self.threshold else "legitimate",
                        confidence=float(prob),
                        inference_time_ms=ms,
                    )
                except Exception as exc:
                    logger.error("Inference error for %s: %s", name, exc)
                    results[name] = BaseModelPrediction(
                        model_name=name, verdict="unknown",
                        confidence=0.5, inference_time_ms=0.0,
                    )
        return results

    @staticmethod
    def _infer_one(loaded: Any, X: np.ndarray) -> tuple[float, float]:
        """Single-model inference. Returns (P(phishing), latency_ms)."""
        t0 = time.monotonic()
        probs_arr = EnsemblePredictionService._loader._predict_single(loaded, X)   # type: ignore[union-attr]
        ms = (time.monotonic() - t0) * 1000
        prob = float(probs_arr[0]) if len(probs_arr) > 0 else 0.5
        return prob, ms

    def _combine(
        self, probs_map: dict[str, np.ndarray], X: np.ndarray | None = None
    ) -> tuple[str, float]:
        """
        Combine base model probabilities using stacking (preferred) or voting (fallback).
        Returns (method_name, ensemble_probability).
        """
        if not probs_map:
            logger.warning("No models loaded for ensemble combination. Falling back to single phishguard_model.pkl.")
            if X is not None:
                try:
                    project_root = Path(__file__).resolve().parents[3]
                    fallback_path = project_root / "artifacts" / "models" / "phishguard_model.pkl"
                    if fallback_path.exists():
                        import joblib
                        fallback_model = joblib.load(fallback_path)
                        p = float(fallback_model.predict_proba(X)[:, 1][0])
                        return "single_model_fallback", p
                except Exception as fallback_exc:
                    logger.error("Single model fallback failed: %s", fallback_exc)
            return "neutral_fallback", 0.5

        stacking = EnsemblePredictionService._stacking
        voting   = EnsemblePredictionService._voting

        if stacking is not None and len(stacking._model_names) > 0:
            try:
                p = float(stacking.predict_proba(probs_map)[0])
                return "stacking", p
            except Exception as exc:
                logger.warning("Stacking predict failed, falling back to voting: %s", exc)

        if voting is not None:
            try:
                p = float(voting.predict_proba(probs_map)[0])
                return "weighted_voting", p
            except Exception as exc:
                logger.warning("Weighted voting predict failed, falling back to soft voting: %s", exc)

        # Last resort: simple average
        vals = [float(v[0]) for v in probs_map.values()]
        return "soft_voting", sum(vals) / max(len(vals), 1)

    def _quick_shap(
        self, X: np.ndarray, probs_map: dict[str, np.ndarray]
    ) -> list[dict[str, Any]]:
        """
        Compute SHAP for the highest-confidence model only (for speed).
        Full multi-model SHAP is done asynchronously.
        """
        if not EnsemblePredictionService._feature_names:
            return []
        try:
            loader = EnsemblePredictionService._loader
            if loader is None:
                return []
            # Pick model with highest absolute confidence deviation from 0.5
            best_name = max(probs_map, key=lambda n: abs(float(probs_map[n][0]) - 0.5))
            loaded    = self.get_loaded_model(best_name)
            if loaded is None:
                return []

            from ml.ensemble.explainability.shap.shap_engine import SHAPEngine
            engine = SHAPEngine(EnsemblePredictionService._feature_names)

            model_type = loaded.model_type
            if model_type in ("rf", "xgb"):
                result = engine.explain_local(loaded.model, X[0], model_name=best_name, model_type="tree")
            else:
                result = engine.explain_local(loaded.model, X[0], model_name=best_name, model_type="dnn")

            return result.feature_ranking[:10]
        except Exception as exc:
            logger.warning("Quick SHAP failed: %s", exc)
            return []

    def _to_array(self, feature_vector: dict[str, Any] | np.ndarray) -> np.ndarray:
        """Convert feature dict or array to (1, n_features) float64 array."""
        if isinstance(feature_vector, np.ndarray):
            X = feature_vector.reshape(1, -1) if feature_vector.ndim == 1 else feature_vector
            return np.nan_to_num(X.astype(np.float64), nan=0.0)

        import re
        url = feature_vector.get("url", "")

        # Map backend feature names to model expected names
        mapped = {}
        mapped["url_length"] = feature_vector.get("url_length")
        
        # Dot count
        mapped["url_dot_count"] = feature_vector.get("url_dot_count")
        if mapped["url_dot_count"] is None:
            mapped["url_dot_count"] = feature_vector.get("dot_count")
            
        # Hyphen count
        mapped["url_hyphen_count"] = feature_vector.get("url_hyphen_count")
        if mapped["url_hyphen_count"] is None:
            mapped["url_hyphen_count"] = feature_vector.get("hyphen_count")
            
        # Digit count
        mapped["url_digit_count"] = feature_vector.get("url_digit_count")
        if mapped["url_digit_count"] is None and url:
            mapped["url_digit_count"] = float(sum(c.isdigit() for c in url))
            
        # Special char count
        mapped["url_special_char_count"] = feature_vector.get("url_special_char_count")
        if mapped["url_special_char_count"] is None and url:
            mapped["url_special_char_count"] = float(len(re.findall(r'[!$&\'()*+,;=\[\]{}|\\^`<>]', url)))
            
        # At symbol
        mapped["url_has_at_symbol"] = feature_vector.get("url_has_at_symbol")
        if mapped["url_has_at_symbol"] is None:
            if url:
                mapped["url_has_at_symbol"] = int("@" in url)
            else:
                at_cnt = feature_vector.get("at_symbol_count")
                mapped["url_has_at_symbol"] = int(at_cnt > 0) if at_cnt is not None else None
                
        # HTTPS
        mapped["url_has_https"] = feature_vector.get("url_has_https")
        if mapped["url_has_https"] is None:
            mapped["url_has_https"] = feature_vector.get("has_https")
            
        # Subdomain count
        mapped["url_subdomain_count"] = feature_vector.get("url_subdomain_count")
        if mapped["url_subdomain_count"] is None:
            mapped["url_subdomain_count"] = feature_vector.get("subdomain_count")
            
        # Path depth
        mapped["url_path_depth"] = feature_vector.get("url_path_depth")
        if mapped["url_path_depth"] is None:
            mapped["url_path_depth"] = feature_vector.get("path_depth")
            
        # Query param count
        mapped["url_query_param_count"] = feature_vector.get("url_query_param_count")
        if mapped["url_query_param_count"] is None:
            mapped["url_query_param_count"] = feature_vector.get("query_param_count")
            
        # IP address
        mapped["url_has_ip_address"] = feature_vector.get("url_has_ip_address")
        if mapped["url_has_ip_address"] is None:
            mapped["url_has_ip_address"] = feature_vector.get("has_ip_address")
            
        # Port
        mapped["url_has_port"] = feature_vector.get("url_has_port")
        if mapped["url_has_port"] is None:
            mapped["url_has_port"] = feature_vector.get("has_port")
            
        # Hostname length
        mapped["url_length_hostname"] = feature_vector.get("url_length_hostname")
        if mapped["url_length_hostname"] is None:
            mapped["url_length_hostname"] = feature_vector.get("hostname_length")
            
        # Entropy
        mapped["url_entropy"] = feature_vector.get("url_entropy")
        if mapped["url_entropy"] is None:
            mapped["url_entropy"] = feature_vector.get("entropy")

        feature_names = EnsemblePredictionService._feature_names
        if not feature_names:
            vals = [float(v) if v is not None else 0.0
                    for v in mapped.values()]
            return np.nan_to_num(np.array([vals], dtype=np.float64), nan=0.0)

        vals = [
            float(mapped.get(n, 0.0))
            if mapped.get(n) is not None else 0.0
            for n in feature_names
        ]
        return np.nan_to_num(np.array([vals], dtype=np.float64), nan=0.0)
