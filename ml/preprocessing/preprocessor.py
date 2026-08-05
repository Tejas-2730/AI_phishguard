"""
PhishGuard – ML Preprocessor
==============================
Handles the full preprocessing pipeline for classical ML models (RF, XGBoost):
  1. Load Parquet splits from the feature store
  2. Separate feature matrix from labels and metadata
  3. Impute missing values  (median / mean / mode)
  4. Outlier clipping       (IQR or Z-score)
  5. Feature scaling        (StandardScaler / MinMaxScaler / RobustScaler)
  6. Categorical encoding   (label-encode string columns, then drop them)
  7. Return numpy arrays + feature name list

Architecture decisions:
  - All transformers are fit on X_train and applied to X_val / X_test.
    This enforces the strict no-leakage rule: validation/test statistics
    must never influence the preprocessing parameters.
  - sklearn Pipeline is NOT used here intentionally. A Pipeline bundles
    transformers so they can be pickled as a single artifact, which is
    desirable in production, but makes it harder to inspect intermediate
    outputs during research. We use step-by-step transforms and expose
    each fitted transformer for debugging and for the Prediction Service.
  - All fitted transformers are stored as attributes so the Prediction
    Service can apply identical preprocessing to single-sample inputs
    without re-running the full pipeline.
  - Outlier clipping (IQR/Z-score) is applied before scaling so outliers
    don't distort the StandardScaler's mean/std estimate.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import LabelEncoder, MinMaxScaler, RobustScaler, StandardScaler

from ml.ml_config import MLConfig, PreprocessingConfig

logger = logging.getLogger(__name__)

# Columns that are metadata (not features for ML)
_META_COLS: frozenset[str] = frozenset({
    "url", "label", "source", "rank", "phish_id", "verified",
    "online", "submission_time", "domain", "analysis_id",
    # String threat-intel fields (handled separately or dropped)
    "registrar_name", "registrant_country", "ssl_issuer",
    "ssl_issuer_org", "ssl_tls_version", "gsb_threat_type",
    "abuseipdb_isp", "abuseipdb_country_code",
})


class MLPreprocessor:
    """
    Fit-on-train, transform-on-all preprocessor for classical ML models.

    Usage:
        prep = MLPreprocessor(config)
        X_train, X_val, X_test, y_train, y_val, y_test = prep.fit_transform(
            train_df, val_df, test_df
        )
        prep.save(path)
        # Later:
        prep2 = MLPreprocessor.load(path)
        X_new = prep2.transform(new_df)
    """

    def __init__(self, config: MLConfig) -> None:
        self.config = config
        self.feature_names: list[str] = []
        self._imputer: SimpleImputer | None = None
        self._scaler: StandardScaler | MinMaxScaler | RobustScaler | None = None
        self._label_encoders: dict[str, LabelEncoder] = {}
        self._clip_bounds: dict[str, tuple[float, float]] = {}   # col → (lower, upper)

    # ── Public interface ──────────────────────────────────────────────────

    def fit_transform(
        self,
        train_df: pd.DataFrame,
        val_df:   pd.DataFrame,
        test_df:  pd.DataFrame,
        label_col: str = "label",
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray,
               np.ndarray, np.ndarray, np.ndarray]:
        """
        Fit on train, transform all three splits.

        Returns:
            X_train, X_val, X_test (float64 arrays)
            y_train, y_val, y_test (float64 arrays)
        """
        # Extract labels
        y_train = train_df[label_col].values.astype(np.float64)
        y_val   = val_df[label_col].values.astype(np.float64)
        y_test  = test_df[label_col].values.astype(np.float64)

        # Build feature matrix from numeric columns
        X_train_df = self._select_features(train_df)
        X_val_df   = self._select_features(val_df)
        X_test_df  = self._select_features(test_df)
        self.feature_names = X_train_df.columns.tolist()

        logger.info("Feature matrix: %d columns", len(self.feature_names))

        # 1. Impute
        X_train_df = self._fit_impute(X_train_df)
        X_val_df   = self._transform_impute(X_val_df)
        X_test_df  = self._transform_impute(X_test_df)

        # 2. Clip outliers
        pcfg = self.config.preprocessing
        if pcfg.outlier_method != "none":
            X_train_df = self._fit_clip(X_train_df, pcfg)
            X_val_df   = self._apply_clip(X_val_df)
            X_test_df  = self._apply_clip(X_test_df)

        # 3. Scale
        if pcfg.scaler != "none":
            X_train_df = self._fit_scale(X_train_df, pcfg)
            X_val_df   = self._apply_scale(X_val_df)
            X_test_df  = self._apply_scale(X_test_df)

        return (
            X_train_df.values.astype(np.float64),
            X_val_df.values.astype(np.float64),
            X_test_df.values.astype(np.float64),
            y_train, y_val, y_test,
        )

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        """
        Apply fitted preprocessing to new data (prediction time).

        Args:
            df: DataFrame with the same column schema as the training data.

        Returns:
            Preprocessed float64 array.
        """
        X_df = self._select_features(df, fit=False)
        # Reindex to match training feature order (fill missing with NaN)
        X_df = X_df.reindex(columns=self.feature_names, fill_value=np.nan)
        X_df = self._transform_impute(X_df)
        X_df = self._apply_clip(X_df)
        X_df = self._apply_scale(X_df)
        return X_df.values.astype(np.float64)

    def save(self, directory: str | Path) -> None:
        """Persist all fitted transformers to *directory*."""
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        if self._imputer:
            joblib.dump(self._imputer, d / "imputer.joblib")
        if self._scaler:
            joblib.dump(self._scaler, d / "scaler.joblib")
        if self._label_encoders:
            joblib.dump(self._label_encoders, d / "label_encoders.joblib")
        if self._clip_bounds:
            joblib.dump(self._clip_bounds, d / "clip_bounds.joblib")
        joblib.dump(self.feature_names, d / "feature_names.joblib")
        logger.info("Preprocessor saved → %s", d)

    @classmethod
    def load(cls, directory: str | Path, config: MLConfig | None = None) -> "MLPreprocessor":
        """Restore a fitted preprocessor from *directory*."""
        d = Path(directory)
        prep = cls(config or MLConfig.default())
        prep.feature_names = joblib.load(d / "feature_names.joblib")
        for name, attr in [
            ("imputer.joblib",       "_imputer"),
            ("scaler.joblib",        "_scaler"),
            ("label_encoders.joblib","_label_encoders"),
            ("clip_bounds.joblib",   "_clip_bounds"),
        ]:
            path = d / name
            if path.exists():
                setattr(prep, attr, joblib.load(path))
        logger.info("Preprocessor loaded from %s  (%d features)", d, len(prep.feature_names))
        return prep

    # ── Private helpers ───────────────────────────────────────────────────

    def _select_features(
        self, df: pd.DataFrame, fit: bool = True
    ) -> pd.DataFrame:
        """
        Extract numeric feature columns from df, dropping metadata and
        string columns that cannot be directly used by tree-based models.
        """
        candidates = [c for c in df.columns if c not in _META_COLS]
        # Keep only numeric columns (float/int/bool); drop strings
        numeric = df[candidates].select_dtypes(include=[np.number, bool])
        return numeric.astype(float)

    def _fit_impute(self, X: pd.DataFrame) -> pd.DataFrame:
        strategy = self.config.preprocessing.imputation_strategy
        self._imputer = SimpleImputer(strategy=strategy)
        arr = self._imputer.fit_transform(X.values)
        return pd.DataFrame(arr, columns=X.columns, index=X.index)

    def _transform_impute(self, X: pd.DataFrame) -> pd.DataFrame:
        if self._imputer is None:
            return X
        X_aligned = X.reindex(columns=self._imputer.feature_names_in_, fill_value=np.nan)
        arr = self._imputer.transform(X_aligned.values)
        return pd.DataFrame(arr, columns=X_aligned.columns, index=X.index)

    def _fit_clip(self, X: pd.DataFrame, cfg: PreprocessingConfig) -> pd.DataFrame:
        """Fit outlier clip bounds on training data."""
        self._clip_bounds = {}
        if cfg.outlier_method == "iqr":
            Q1 = X.quantile(0.25)
            Q3 = X.quantile(0.75)
            IQR = Q3 - Q1
            for col in X.columns:
                lo = Q1[col] - cfg.outlier_threshold * IQR[col]
                hi = Q3[col] + cfg.outlier_threshold * IQR[col]
                self._clip_bounds[col] = (float(lo), float(hi))
        elif cfg.outlier_method == "zscore":
            mu, sigma = X.mean(), X.std()
            for col in X.columns:
                lo = mu[col] - cfg.outlier_threshold * sigma[col]
                hi = mu[col] + cfg.outlier_threshold * sigma[col]
                self._clip_bounds[col] = (float(lo), float(hi))
        return self._apply_clip(X)

    def _apply_clip(self, X: pd.DataFrame) -> pd.DataFrame:
        if not self._clip_bounds:
            return X
        X = X.copy()
        for col in X.columns:
            if col in self._clip_bounds:
                lo, hi = self._clip_bounds[col]
                X[col] = X[col].clip(lower=lo, upper=hi)
        return X

    def _fit_scale(self, X: pd.DataFrame, cfg: PreprocessingConfig) -> pd.DataFrame:
        scalers = {
            "standard": StandardScaler(),
            "minmax":   MinMaxScaler(),
            "robust":   RobustScaler(),
        }
        self._scaler = scalers.get(cfg.scaler, StandardScaler())
        arr = self._scaler.fit_transform(X.values)
        return pd.DataFrame(arr, columns=X.columns, index=X.index)

    def _apply_scale(self, X: pd.DataFrame) -> pd.DataFrame:
        if self._scaler is None:
            return X
        X_aligned = X.reindex(columns=self.feature_names, fill_value=0.0)
        arr = self._scaler.transform(X_aligned.values)
        return pd.DataFrame(arr, columns=X_aligned.columns, index=X.index)
