"""
PhishGuard – Data Balancer
============================
Handles class imbalance in the training set.

Strategies:
  none        – return data unchanged
  undersample – RandomUnderSampler (reduce majority)
  oversample  – RandomOverSampler  (duplicate minority)
  smote       – Synthetic Minority Over-sampling (Chawla et al. 2002)

CRITICAL: Apply balancing ONLY to the training set (after the split).
Applying before the split causes data leakage.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from imblearn.over_sampling import SMOTE, RandomOverSampler
from imblearn.under_sampling import RandomUnderSampler

from src.utils.config import BalancingConfig, get_logger

logger = get_logger(__name__)


@dataclass
class BalancingReport:
    strategy: str = ""
    before:   dict[str, int] = field(default_factory=dict)
    after:    dict[str, int] = field(default_factory=dict)

    def log(self) -> None:
        logger.info("=== Balancing Report ===")
        logger.info("  Strategy : %s", self.strategy)
        logger.info("  Before   : phishing=%d  legitimate=%d",
                    self.before.get("phishing", 0), self.before.get("legitimate", 0))
        logger.info("  After    : phishing=%d  legitimate=%d",
                    self.after.get("phishing", 0), self.after.get("legitimate", 0))


class DataBalancer:
    """
    Balance the TRAINING feature matrix.

    X must contain ONLY numeric columns (no 'url' strings).
    The caller is responsible for separating metadata before calling balance().

    Usage:
        balancer = DataBalancer(config.balancing)
        X_bal, y_bal, report = balancer.balance(X_train, y_train)
    """

    def __init__(self, config: BalancingConfig) -> None:
        self.config = config

    def balance(
        self, X: pd.DataFrame, y: pd.Series
    ) -> tuple[pd.DataFrame, pd.Series, BalancingReport]:
        report = BalancingReport(
            strategy=self.config.strategy,
            before={"phishing": int((y == 1).sum()), "legitimate": int((y == 0).sum())},
        )
        fn = {
            "none":       self._no_balance,
            "undersample": self._undersample,
            "oversample":  self._oversample,
            "smote":       self._smote,
        }.get(self.config.strategy, self._no_balance)

        X_bal, y_bal = fn(X, y)
        report.after = {"phishing": int((y_bal == 1).sum()), "legitimate": int((y_bal == 0).sum())}
        report.log()
        return X_bal, y_bal, report

    def run_comparison(
        self, X: pd.DataFrame, y: pd.Series
    ) -> dict[str, dict[str, int]]:
        """Run all strategies and return counts for research comparison."""
        results: dict[str, dict[str, int]] = {}
        orig = self.config.strategy
        for strategy in ("none", "undersample", "oversample", "smote"):
            try:
                self.config.strategy = strategy          # type: ignore[misc]
                _, y_b, _ = self.balance(X.copy(), y.copy())
                results[strategy] = {
                    "phishing":    int((y_b == 1).sum()),
                    "legitimate":  int((y_b == 0).sum()),
                    "total":       len(y_b),
                }
            except Exception as exc:
                results[strategy] = {"error": str(exc)}  # type: ignore[assignment]
        self.config.strategy = orig                       # type: ignore[misc]
        return results

    # ── strategies ────────────────────────────────────────────────────────

    def _no_balance(self, X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series]:
        logger.info("Balancing: none (data unchanged)")
        return X, y

    def _undersample(self, X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series]:
        logger.info("Balancing: RandomUnderSampler (ratio=%.2f)", self.config.target_ratio)
        rus = RandomUnderSampler(sampling_strategy=self.config.target_ratio, random_state=42)
        X_r, y_r = rus.fit_resample(X, y)
        return pd.DataFrame(X_r, columns=X.columns), pd.Series(y_r, name=y.name)

    def _oversample(self, X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series]:
        logger.info("Balancing: RandomOverSampler (ratio=%.2f)", self.config.target_ratio)
        ros = RandomOverSampler(sampling_strategy=self.config.target_ratio, random_state=42)
        X_r, y_r = ros.fit_resample(X, y)
        return pd.DataFrame(X_r, columns=X.columns), pd.Series(y_r, name=y.name)

    def _smote(self, X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series]:
        logger.info("Balancing: SMOTE (ratio=%.2f, k=%d)",
                    self.config.target_ratio, self.config.smote_k_neighbors)
        X_imp = X.fillna(X.median(numeric_only=True))
        smote = SMOTE(
            sampling_strategy=self.config.target_ratio,
            k_neighbors=self.config.smote_k_neighbors,
            random_state=42,
        )
        X_r, y_r = smote.fit_resample(X_imp.values, y.values)
        return pd.DataFrame(X_r, columns=X.columns), pd.Series(y_r, name=y.name)
