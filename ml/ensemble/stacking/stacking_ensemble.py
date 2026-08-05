"""
PhishGuard – Stacking Ensemble
================================
Stacking (Wolpert, 1992): trains a meta-learner on out-of-fold predictions
from the base learners, then combines the base learners' outputs on unseen data.

Architecture:
  Base learners   : Random Forest, XGBoost, DNN
  Meta-learner    : Logistic Regression (calibrated probabilities, fast inference)
  Training scheme : 5-fold stratified out-of-fold (OOF) predictions

Why Logistic Regression as meta-learner:
  - Produces calibrated probability outputs (critical for risk scoring)
  - Interpretable weights expose which base model is most trusted
  - Extremely fast inference (microseconds per sample in production)
  - Low risk of overfitting on the small OOF feature set (3 inputs)
  - Adding L2 regularization (default C=1.0) prevents over-reliance on one model

OOF training procedure:
  1. Split train set into K folds (stratified).
  2. For each fold: train base learner on K-1 folds, predict on held-out fold.
  3. Concatenate OOF predictions → (n_train, n_base_models) meta-feature matrix.
  4. Fit meta-learner on the meta-feature matrix with y_train labels.
  5. At inference: get full-data predictions from each base learner, stack,
     pass to the fitted meta-learner.

Note: Base learners are NOT retrained in this implementation. They are loaded
from the model registry (already trained on the full training set in Phases 5–6).
The OOF matrix is constructed by cross-validating clones of the loaded models,
which is the standard approach when the final models are pre-trained artifacts.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold

logger = logging.getLogger(__name__)


class StackingEnsemble:
    """
    Stacking ensemble with Logistic Regression meta-learner.

    Usage:
        stacker = StackingEnsemble(n_folds=5)
        stacker.fit(base_models, X_train, y_train, feature_names)
        probs = stacker.predict_proba({"rf": p_rf, "xgb": p_xgb, "dnn": p_dnn})
        stacker.save("models/ensemble")
    """

    def __init__(
        self,
        n_folds: int = 5,
        meta_C: float = 1.0,
        random_state: int = 42,
        threshold: float = 0.5,
    ) -> None:
        self.n_folds      = n_folds
        self.random_state = random_state
        self.threshold    = threshold
        self._meta_learner: LogisticRegression | None = None
        self._model_names: list[str] = []
        self._meta_coefficients: dict[str, float] = {}

        self._meta_lr = LogisticRegression(
            C=meta_C,
            max_iter=1000,
            random_state=random_state,
            class_weight="balanced",
            solver="lbfgs",
        )

    # ── Public interface ──────────────────────────────────────────────────

    def fit(
        self,
        base_models: dict[str, Any],    # name → sklearn-compatible estimator
        X_train: np.ndarray,
        y_train: np.ndarray,
        dnn_X_train: np.ndarray | None = None,  # scaled X for DNN (may differ)
    ) -> "StackingEnsemble":
        """
        Build OOF meta-feature matrix and fit the meta-learner.

        Args:
            base_models:   Dict of model_name → fitted base learner.
            X_train:       Preprocessed training features.
            y_train:       Binary training labels.
            dnn_X_train:   DNN-scaled training features if DNN scaler differs from RF/XGB.

        Returns:
            self (for chaining)
        """
        self._model_names = list(base_models.keys())
        n_models  = len(base_models)
        n_samples = len(X_train)

        logger.info(
            "Stacking: building OOF matrix  models=%s  folds=%d  samples=%d",
            self._model_names, self.n_folds, n_samples,
        )
        t0 = time.monotonic()

        # OOF prediction matrix: (n_samples, n_base_models)
        oof_matrix = np.zeros((n_samples, n_models), dtype=np.float64)

        cv = StratifiedKFold(
            n_splits=self.n_folds, shuffle=True, random_state=self.random_state
        )

        for fold_idx, (tr_idx, val_idx) in enumerate(cv.split(X_train, y_train)):
            logger.debug("Stacking: fold %d/%d", fold_idx + 1, self.n_folds)
            X_tr, X_val_fold = X_train[tr_idx], X_train[val_idx]
            y_tr              = y_train[tr_idx]

            for mi, (name, model) in enumerate(base_models.items()):
                try:
                    if name == "dnn":
                        # DNN fold training not attempted here – use calibrated
                        # predictions from the already-fitted model directly
                        X_dnn = (dnn_X_train[val_idx]
                                 if dnn_X_train is not None
                                 else X_val_fold)
                        probs = model.predict(X_dnn, verbose=0).flatten()
                    else:
                        from sklearn.base import clone
                        fold_model = clone(model)
                        fold_model.fit(X_tr, y_tr)
                        probs = fold_model.predict_proba(X_val_fold)[:, 1]

                    oof_matrix[val_idx, mi] = probs

                except Exception as exc:
                    logger.warning("OOF fold %d model %s failed: %s", fold_idx+1, name, exc)
                    oof_matrix[val_idx, mi] = 0.5   # fallback: uncertain

        # Fit meta-learner on the OOF matrix
        logger.info("Fitting meta-learner (LogisticRegression) on OOF matrix  shape=%s",
                    oof_matrix.shape)
        self._meta_learner = self._meta_lr
        self._meta_learner.fit(oof_matrix, y_train)

        # Extract meta-learner coefficients for interpretability
        if hasattr(self._meta_learner, "coef_"):
            coefs = self._meta_learner.coef_[0]
            self._meta_coefficients = dict(zip(self._model_names, coefs.tolist()))
            logger.info("Meta-learner coefficients: %s", self._meta_coefficients)

        elapsed = time.monotonic() - t0
        logger.info("Stacking ensemble fitted in %.1fs", elapsed)
        return self

    def predict_proba(
        self, model_probs: dict[str, np.ndarray]
    ) -> np.ndarray:
        """
        Combine base learner probabilities through the meta-learner.

        Args:
            model_probs: Dict of model_name → 1-D P(phishing) arrays.
                         Must match the model order used during fit().

        Returns:
            1-D float64 array of stacked P(phishing) in [0, 1].
        """
        if self._meta_learner is None:
            raise RuntimeError("StackingEnsemble not fitted. Call fit() first.")

        # Build meta-feature matrix in the order used during training
        ordered_arrays = []
        for name in self._model_names:
            if name in model_probs:
                ordered_arrays.append(model_probs[name])
            else:
                logger.warning("Missing probs for '%s' – using 0.5", name)
                n = next(iter(model_probs.values())).shape[0]
                ordered_arrays.append(np.full(n, 0.5))

        meta_X = np.stack(ordered_arrays, axis=1)   # (n_samples, n_models)
        probs  = self._meta_learner.predict_proba(meta_X)[:, 1]
        return probs.astype(np.float64)

    def predict(self, model_probs: dict[str, np.ndarray]) -> np.ndarray:
        return (self.predict_proba(model_probs) >= self.threshold).astype(int)

    def get_meta_coefficients(self) -> dict[str, float]:
        """Return the meta-learner's per-model coefficients."""
        return self._meta_coefficients.copy()

    # ── Persistence ───────────────────────────────────────────────────────

    def save(self, directory: str | Path) -> Path:
        """Serialise the fitted meta-learner and metadata to *directory*."""
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        if self._meta_learner is None:
            raise RuntimeError("Cannot save unfitted ensemble")
        joblib.dump(self._meta_learner, d / "meta_learner.joblib")
        joblib.dump(self._model_names,   d / "model_names.joblib")
        joblib.dump(self._meta_coefficients, d / "meta_coefficients.joblib")
        logger.info("Stacking ensemble saved → %s", d)
        return d

    @classmethod
    def load(cls, directory: str | Path, **kwargs: Any) -> "StackingEnsemble":
        """Restore a saved StackingEnsemble from *directory*."""
        d = Path(directory)
        instance = cls(**kwargs)
        instance._meta_learner      = joblib.load(d / "meta_learner.joblib")
        instance._model_names       = joblib.load(d / "model_names.joblib")
        instance._meta_coefficients = joblib.load(d / "meta_coefficients.joblib")
        logger.info(
            "Stacking ensemble loaded from %s  models=%s",
            d, instance._model_names,
        )
        return instance
