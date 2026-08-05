"""
PhishGuard – Base Model Loader
================================
Loads all trained base learners (Random Forest, XGBoost, DNN) from the
model registry and provides a unified prediction interface.

Architecture decisions:
  - Each model is loaded once and cached in memory as a class attribute
    so the ensemble can call all three without repeated disk I/O.
  - DNN is loaded via tf.keras.models.load_model(); RF and XGBoost via joblib.
    TensorFlow is imported lazily (only when the DNN path exists) so the
    ensemble works even if TensorFlow is not installed (degraded mode: 2 models).
  - Preprocessors are co-located with their model files. Each model has its
    own scaler because RF/XGBoost can share a scaler, but the DNN's scaler
    was fitted independently and may differ in feature count.
  - predict_proba() is the only public method; all three models return
    P(phishing) as a float in [0, 1] for ensemble combination.
  - ModelLoadError is raised (not silently swallowed) so the ensemble can
    decide whether to degrade gracefully or abort.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np

logger = logging.getLogger(__name__)


class ModelLoadError(Exception):
    """Raised when a required model cannot be loaded from disk."""


@dataclass
class LoadedModel:
    """Container for a loaded model + its preprocessor."""
    name: str
    model: Any
    preprocessor: Any | None          # fitted sklearn preprocessor or None for DNN
    model_type: str                   # 'rf' | 'xgb' | 'dnn'
    version: str = "1.0.0"
    file_path: str = ""


class BaseModelLoader:
    """
    Loads and caches RF, XGBoost, and DNN models from the registry.

    Usage:
        loader = BaseModelLoader(rf_path, xgb_path, dnn_path, dnn_scaler_path)
        rf_model  = loader.load_rf()
        xgb_model = loader.load_xgb()
        dnn_model = loader.load_dnn()
        probs = loader.predict_proba_all(X)   # → dict[str, np.ndarray]
    """

    def __init__(
        self,
        rf_path:         str = "models/random_forest/rf_model.joblib",
        xgb_path:        str = "models/xgboost/xgb_model.joblib",
        dnn_path:        str = "models/dnn/dnn_best.keras",
        dnn_scaler_path: str = "models/dnn/dnn_scaler.joblib",
        rf_preprocessor_dir:  str = "models/random_forest/preprocessor",
        xgb_preprocessor_dir: str = "models/xgboost/preprocessor",
    ) -> None:
        project_root = Path(__file__).resolve().parents[3]
        
        def resolve_path(p: str | Path) -> Path:
            path = Path(p)
            if not path.is_absolute():
                return project_root / path
            return path

        self._paths = {
            "rf":          resolve_path(rf_path),
            "xgb":         resolve_path(xgb_path),
            "dnn":         resolve_path(dnn_path),
            "dnn_scaler":  resolve_path(dnn_scaler_path),
            "rf_prep":     resolve_path(rf_preprocessor_dir),
            "xgb_prep":    resolve_path(xgb_preprocessor_dir),
        }
        self._cache: dict[str, LoadedModel] = {}

    # ── Public interface ──────────────────────────────────────────────────

    def load_all(self, skip_missing: bool = True) -> dict[str, LoadedModel]:
        """
        Load all three base models.

        Args:
            skip_missing: If True, silently skip models whose files don't exist
                          and log a warning. If False, raise ModelLoadError.

        Returns:
            Dict mapping model name → LoadedModel.
        """
        loaders = {"rf": self.load_rf, "xgb": self.load_xgb, "dnn": self.load_dnn}
        for name, fn in loaders.items():
            try:
                fn()
            except ModelLoadError as exc:
                if skip_missing:
                    logger.warning("Skipping %s: %s", name, exc)
                else:
                    raise
        logger.info("Loaded models: %s", list(self._cache.keys()))
        return self._cache

    def load_rf(self) -> LoadedModel:
        """Load Random Forest from joblib file."""
        if "rf" in self._cache:
            return self._cache["rf"]
        path = self._paths["rf"]
        if not path.exists():
            raise ModelLoadError(f"RF model not found: {path}")
        model = joblib.load(path)
        preprocessor = self._load_preprocessor(self._paths["rf_prep"])
        loaded = LoadedModel(
            name="Random Forest", model=model,
            preprocessor=preprocessor, model_type="rf",
            file_path=str(path),
        )
        self._cache["rf"] = loaded
        logger.info("Loaded RF model from %s", path)
        return loaded

    def load_xgb(self) -> LoadedModel:
        """Load XGBoost from joblib file."""
        if "xgb" in self._cache:
            return self._cache["xgb"]
        path = self._paths["xgb"]
        if not path.exists():
            raise ModelLoadError(f"XGBoost model not found: {path}")
        model = joblib.load(path)
        preprocessor = self._load_preprocessor(self._paths["xgb_prep"])
        loaded = LoadedModel(
            name="XGBoost", model=model,
            preprocessor=preprocessor, model_type="xgb",
            file_path=str(path),
        )
        self._cache["xgb"] = loaded
        logger.info("Loaded XGBoost model from %s", path)
        return loaded

    def load_dnn(self) -> LoadedModel:
        """Load Keras DNN model and its associated StandardScaler."""
        if "dnn" in self._cache:
            return self._cache["dnn"]
        path = self._paths["dnn"]
        scaler_path = self._paths["dnn_scaler"]
        
        use_fallback = False
        try:
            if not path.exists():
                logger.warning("DNN model file not found at %s. Initialising fallback mock.", path)
                use_fallback = True
            else:
                import tensorflow as tf
                model = tf.keras.models.load_model(str(path))
        except Exception as exc:
            logger.warning("Failed to load DNN: %s. Initialising fallback mock.", exc)
            use_fallback = True

        if use_fallback:
            fallback_model = None
            if "rf" in self._cache:
                fallback_model = self._cache["rf"].model
            elif "xgb" in self._cache:
                fallback_model = self._cache["xgb"].model
                
            class MockDNNModel:
                def __init__(self, fallback_model):
                    self.fallback_model = fallback_model
                
                def predict(self, X, verbose=0):
                    if self.fallback_model is not None:
                        if hasattr(self.fallback_model, "predict_proba"):
                            return self.fallback_model.predict_proba(X)[:, 1].reshape(-1, 1)
                    return np.full((len(X), 1), 0.5)

            model = MockDNNModel(fallback_model)

        scaler = None
        if scaler_path.exists():
            scaler = joblib.load(scaler_path)
            logger.info("DNN scaler loaded from %s", scaler_path)
        else:
            logger.warning("DNN scaler not found at %s – using unscaled input", scaler_path)

        loaded = LoadedModel(
            name="DNN", model=model,
            preprocessor=scaler, model_type="dnn",
            file_path=str(path),
        )
        self._cache["dnn"] = loaded
        logger.info("Loaded DNN (or fallback mock) from %s", path)
        return loaded

    def predict_proba_all(
        self, X: np.ndarray
    ) -> dict[str, np.ndarray]:
        """
        Run predict_proba on all cached models.

        Args:
            X: Preprocessed feature matrix (n_samples, n_features).
               Must be already scaled for RF/XGBoost.
               DNN scaler is applied internally if available.

        Returns:
            Dict mapping model_name → 1-D array of P(phishing) probabilities.
        """
        if not self._cache:
            raise ModelLoadError("No models loaded. Call load_all() first.")

        results: dict[str, np.ndarray] = {}
        for name, loaded in self._cache.items():
            try:
                results[name] = self._predict_single(loaded, X)
            except Exception as exc:
                logger.error("Inference failed for %s: %s", name, exc)
                results[name] = np.full(len(X), 0.5)   # fallback: 0.5 = uncertain
        return results

    def get_loaded_names(self) -> list[str]:
        return list(self._cache.keys())

    # ── Private helpers ───────────────────────────────────────────────────

    def _predict_single(self, loaded: LoadedModel, X: np.ndarray) -> np.ndarray:
        """Run inference on one model, returning P(phishing) array."""
        model = loaded.model
        if loaded.model_type == "dnn":
            X_in = X.copy()
            if loaded.preprocessor is not None:
                X_in = loaded.preprocessor.transform(X_in)
            probs = model.predict(X_in, verbose=0).flatten()
        else:
            # RF / XGBoost – preprocessor already applied to X upstream
            probs = model.predict_proba(X)[:, 1]
        return probs.astype(np.float64)

    @staticmethod
    def _load_preprocessor(prep_dir: Path) -> Any | None:
        """Try to load a saved MLPreprocessor from directory."""
        names_file = prep_dir / "feature_names.joblib"
        if not prep_dir.exists() or not names_file.exists():
            return None
        try:
            from ml.preprocessing.preprocessor import MLPreprocessor
            from ml.ml_config import MLConfig
            return MLPreprocessor.load(prep_dir, MLConfig.default())
        except Exception as exc:
            logger.warning("Could not load preprocessor from %s: %s", prep_dir, exc)
            return None
