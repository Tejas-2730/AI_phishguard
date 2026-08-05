"""
PhishGuard – Feature Selector
================================
Implements four selection strategies with a unified API:
  mutual_info    – select top-K by mutual information score
  rfe            – recursive feature elimination with cross-validation
  xgb_importance – select top-K by XGBoost gain importance
  none           – pass all features through unchanged

Architecture decisions:
  - Each strategy returns a list[str] of selected feature names so that
    both the classical ML pipeline and the DNN pipeline can apply the
    same selection by column name indexing.
  - Strategies are run on the preprocessed training data (float64 array
    with imputation/scaling already applied).
  - FeatureRankingReport logs a ranked table for inclusion in the
    research paper (Table: Feature Importance Ranking).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.feature_selection import (
    SelectKBest,
    VarianceThreshold,
    mutual_info_classif,
    RFECV,
)
from sklearn.ensemble import RandomForestClassifier

from ml.ml_config import MLConfig

logger = logging.getLogger(__name__)


@dataclass
class FeatureRankingReport:
    method: str
    selected_features: list[str]
    scores: dict[str, float] = field(default_factory=dict)
    n_total: int = 0
    n_selected: int = 0

    def log(self) -> None:
        logger.info("=== Feature Selection [%s] ===", self.method)
        logger.info("  Total features   : %d", self.n_total)
        logger.info("  Selected features: %d", self.n_selected)
        if self.scores:
            ranked = sorted(self.scores.items(), key=lambda x: x[1], reverse=True)
            logger.info("  Top 10 features by score:")
            for i, (name, score) in enumerate(ranked[:10], 1):
                logger.info("    %2d. %-40s  %.4f", i, name, score)


class FeatureSelector:
    """
    Selects the most predictive features from the preprocessed training set.

    Usage:
        selector = FeatureSelector(config)
        selected_names = selector.select(X_train, y_train, feature_names)
        X_train_sel = X_train[:, selector.selected_indices]
    """

    def __init__(self, config: MLConfig) -> None:
        self.config = config
        self.selected_names: list[str] = []
        self.selected_indices: list[int] = []
        self._report: FeatureRankingReport | None = None

    def select(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        feature_names: list[str],
    ) -> list[str]:
        """
        Fit feature selection on training data and return selected feature names.

        Args:
            X_train:       Preprocessed training feature matrix (n_samples, n_features).
            y_train:       Binary training labels.
            feature_names: Column names aligned with X_train columns.

        Returns:
            List of selected feature names.
        """
        cfg = self.config.feature_selection
        method = cfg.method

        # Step 0: always remove zero-variance features first
        X_train, feature_names = self._remove_zero_variance(X_train, feature_names)

        if method == "none":
            self.selected_names   = feature_names
            self.selected_indices = list(range(len(feature_names)))
            logger.info("Feature selection: none – using all %d features", len(feature_names))
            return self.selected_names

        if method == "mutual_info":
            self.selected_names, scores = self._mutual_info(X_train, y_train, feature_names)
        elif method == "rfe":
            self.selected_names, scores = self._rfe(X_train, y_train, feature_names)
        elif method == "xgb_importance":
            self.selected_names, scores = self._xgb_importance(X_train, y_train, feature_names)
        else:
            logger.warning("Unknown selection method '%s' – using all features", method)
            self.selected_names, scores = feature_names, {}

        self.selected_indices = [feature_names.index(n) for n in self.selected_names]

        self._report = FeatureRankingReport(
            method=method,
            selected_features=self.selected_names,
            scores=scores,
            n_total=len(feature_names),
            n_selected=len(self.selected_names),
        )
        self._report.log()
        return self.selected_names

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Apply feature selection mask to an array."""
        if not self.selected_indices:
            return X
        return X[:, self.selected_indices]

    def get_report(self) -> FeatureRankingReport | None:
        return self._report

    # ── Private strategies ────────────────────────────────────────────────

    def _remove_zero_variance(
        self, X: np.ndarray, names: list[str]
    ) -> tuple[np.ndarray, list[str]]:
        thr = self.config.preprocessing.variance_threshold
        vt = VarianceThreshold(threshold=thr)
        X_out = vt.fit_transform(X)
        mask = vt.get_support()
        kept = [n for n, m in zip(names, mask) if m]
        dropped = len(names) - len(kept)
        if dropped > 0:
            logger.info("Variance threshold: dropped %d zero-variance features", dropped)
        return X_out, kept

    def _mutual_info(
        self, X: np.ndarray, y: np.ndarray, names: list[str]
    ) -> tuple[list[str], dict[str, float]]:
        k = self.config.feature_selection.top_k_features
        if k == -1 or k >= len(names):
            k = len(names)
        sel = SelectKBest(mutual_info_classif, k=k)
        sel.fit(X, y)
        mask   = sel.get_support()
        scores_arr = sel.scores_
        scores = {n: float(scores_arr[i]) for i, n in enumerate(names)}
        selected = [n for n, m in zip(names, mask) if m]
        logger.info("Mutual info: selected top %d / %d features", len(selected), len(names))
        return selected, scores

    def _rfe(
        self, X: np.ndarray, y: np.ndarray, names: list[str]
    ) -> tuple[list[str], dict[str, float]]:
        cfg = self.config.feature_selection
        estimator = RandomForestClassifier(
            n_estimators=100, n_jobs=-1,
            random_state=self.config.random_seed, class_weight="balanced",
        )
        rfecv = RFECV(
            estimator=estimator,
            step=cfg.rfe_step,
            cv=cfg.rfe_cv,
            scoring="roc_auc",
            n_jobs=-1,
        )
        rfecv.fit(X, y)
        mask     = rfecv.support_
        rankings = rfecv.ranking_
        selected = [n for n, m in zip(names, mask) if m]
        # Invert ranking so higher = more important
        scores = {n: float(1.0 / rankings[i]) for i, n in enumerate(names)}
        logger.info("RFE: selected %d / %d features (CV AUC=%.4f)",
                    len(selected), len(names), rfecv.cv_results_["mean_test_score"].max())
        return selected, scores

    def _xgb_importance(
        self, X: np.ndarray, y: np.ndarray, names: list[str]
    ) -> tuple[list[str], dict[str, float]]:
        import xgboost as xgb
        k = self.config.feature_selection.top_k_features
        model = xgb.XGBClassifier(
            n_estimators=200, max_depth=4, learning_rate=0.1,
            tree_method="hist", eval_metric="auc",
            random_state=self.config.random_seed, n_jobs=-1,
        )
        model.fit(X, y)
        importances = model.feature_importances_
        scores = {n: float(importances[i]) for i, n in enumerate(names)}
        ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        if k == -1:
            k = len(names)
        selected = [n for n, _ in ranked[:k]]
        logger.info("XGB importance: selected top %d / %d features", len(selected), len(names))
        return selected, scores
