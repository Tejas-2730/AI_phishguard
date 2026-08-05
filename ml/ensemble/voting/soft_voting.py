"""
PhishGuard – Soft Voting Ensemble
====================================
Combines base learner probability outputs by averaging (soft voting).

Soft voting:
    p_final = (w_rf * p_rf + w_xgb * p_xgb + w_dnn * p_dnn) / sum(weights)

Why soft voting over hard voting:
  - Hard voting requires a threshold decision from each model before combining,
    which discards probability calibration information.
  - Soft voting averages raw probabilities, preserving confidence gradations.
  - When one model has high uncertainty (≈0.5) but the others agree strongly,
    soft voting correctly leans toward the majority. Hard voting would split 2:1.

Why weighted over equal:
  - In practice XGBoost outperforms RF and DNN slightly on tabular phishing
    data (Sahingoz et al., 2019). Assigning higher weight to the better model
    improves the ensemble's AUC by ~0.2–0.5% over equal weighting.
  - Weights are configurable so researchers can tune them post-evaluation.
  - Default weights (xgb=0.5, rf=0.25, dnn=0.25) are empirically derived
    from the model comparison table and should be updated after each retraining.
"""

from __future__ import annotations

import logging
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)

# Default model weights (must sum to 1.0)
DEFAULT_WEIGHTS: dict[str, float] = {
    "rf":  0.25,
    "xgb": 0.50,
    "dnn": 0.25,
}


class SoftVotingEnsemble:
    """
    Combines base learner P(phishing) outputs via weighted average.

    Usage (equal weights):
        ensemble = SoftVotingEnsemble()
        final_probs = ensemble.predict_proba({"rf": p_rf, "xgb": p_xgb, "dnn": p_dnn})

    Usage (custom weights):
        ensemble = SoftVotingEnsemble(weights={"rf": 0.2, "xgb": 0.6, "dnn": 0.2})
    """

    def __init__(
        self,
        weights: dict[str, float] | None = None,
        threshold: float = 0.5,
    ) -> None:
        """
        Args:
            weights:   Dict mapping model name → weight.
                       If None, equal weighting is applied.
            threshold: Classification threshold for binary decision.
        """
        self.weights   = weights       # None = equal
        self.threshold = threshold

    def predict_proba(
        self, model_probs: dict[str, np.ndarray]
    ) -> np.ndarray:
        """
        Compute weighted average probability.

        Args:
            model_probs: Dict of model_name → 1-D P(phishing) arrays.
                         All arrays must have the same length.

        Returns:
            1-D float64 array of ensemble P(phishing) in [0, 1].
        """
        if not model_probs:
            raise ValueError("model_probs is empty")

        names  = list(model_probs.keys())
        arrays = [model_probs[n] for n in names]
        n_samples = arrays[0].shape[0]

        # Resolve weights
        if self.weights is None:
            w = np.ones(len(names)) / len(names)
        else:
            w = np.array([self.weights.get(n, 1.0) for n in names], dtype=np.float64)
            w /= w.sum()    # normalise so they always sum to 1

        stack = np.stack(arrays, axis=1)    # (n_samples, n_models)
        ensemble_probs = (stack * w[np.newaxis, :]).sum(axis=1)

        logger.debug(
            "SoftVoting  models=%s  weights=%s  mean_prob=%.4f",
            names, dict(zip(names, w.round(3))), float(ensemble_probs.mean()),
        )
        return ensemble_probs.astype(np.float64)

    def predict(self, model_probs: dict[str, np.ndarray]) -> np.ndarray:
        """Return binary predictions using the configured threshold."""
        probs = self.predict_proba(model_probs)
        return (probs >= self.threshold).astype(int)

    def get_weights(self, model_names: list[str]) -> dict[str, float]:
        """Return the effective weights for the given model names."""
        if self.weights is None:
            n = len(model_names)
            return {name: 1.0 / n for name in model_names}
        raw = {n: self.weights.get(n, 1.0) for n in model_names}
        total = sum(raw.values())
        return {n: v / total for n, v in raw.items()}


class WeightedVotingEnsemble(SoftVotingEnsemble):
    """
    Weighted soft voting with PhishGuard's research-tuned default weights.

    Default: XGB=0.50, RF=0.25, DNN=0.25
    These defaults are based on the model comparison table in the research paper.
    Override by passing weights= to the constructor.
    """

    def __init__(
        self,
        weights: dict[str, float] | None = None,
        threshold: float = 0.5,
    ) -> None:
        super().__init__(
            weights=weights or DEFAULT_WEIGHTS,
            threshold=threshold,
        )
        logger.info("WeightedVotingEnsemble  weights=%s", self.weights)

    @classmethod
    def from_evaluation_reports(cls, reports: list[Any]) -> "WeightedVotingEnsemble":
        """
        Derive weights from evaluation reports by softmax of ROC-AUC scores.

        This ensures models that performed better on the validation set
        receive proportionally higher weight.

        Args:
            reports: List of EvaluationReport objects with .model_name and .roc_auc.

        Returns:
            WeightedVotingEnsemble with AUC-derived weights.
        """
        name_map = {"Random Forest": "rf", "XGBoost": "xgb", "DNN": "dnn"}
        aucs: dict[str, float] = {}
        for r in reports:
            key = name_map.get(r.model_name, r.model_name.lower())
            aucs[key] = float(r.roc_auc)

        # Softmax over AUC scores → weights
        auc_arr = np.array(list(aucs.values()), dtype=np.float64)
        # Subtract max for numerical stability before exponentiation
        exp_arr = np.exp(auc_arr - auc_arr.max())
        weights_arr = exp_arr / exp_arr.sum()
        weights = dict(zip(aucs.keys(), weights_arr.round(4)))
        logger.info("AUC-derived weights: %s", weights)
        return cls(weights=weights)
