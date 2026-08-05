"""
PhishGuard – DNN Data Preparation
====================================
Loads feature splits, applies StandardScaler, handles class imbalance,
and returns numpy arrays ready for tf.data.Dataset construction.

Architecture decisions:
  - StandardScaler is fitted ONLY on X_train and then applied to val/test.
    This is the canonical ML preprocessing rule: no information from the
    test set must influence any fitted transformer.
  - The scaler is saved to disk alongside the model artifact so the
    production Prediction Service uses the same scaling that training used.
  - Class weight computation uses sklearn.utils.class_weight.compute_class_weight
    which implements the "balanced" heuristic: w_i = n_samples / (n_classes * n_i).
    This is equivalent to over-sampling the minority class proportionally.
  - SMOTE is applied as an alternative to class weights (not both together).
    The pipeline accepts balancing_strategy='class_weight' | 'smote' | 'none'.
  - tf.data.Dataset is returned rather than raw numpy arrays to enable:
    - Memory-efficient batching (no full copy into GPU memory)
    - Automatic prefetching (AUTOTUNE)
    - Shuffle buffer = full training set for true epoch-level shuffling
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight

from ml.dnn.dnn_config import DNNConfig

logger = logging.getLogger(__name__)


class DNNDataPreparator:
    """
    Loads Parquet feature splits and prepares them for DNN training.

    Usage:
        prep = DNNDataPreparator(config)
        X_train, y_train, X_val, y_val, X_test, y_test = prep.prepare()
        class_weights = prep.get_class_weights(y_train)
        prep.save_scaler()
    """

    # Columns that are NOT numeric features (excluded from X)
    _META_COLS = {
        "url", "label", "source", "rank", "phish_id", "verified",
        "online", "submission_time", "domain", "analysis_id",
        # String threat intel fields
        "registrar_name", "registrant_country", "ssl_issuer",
        "ssl_issuer_org", "ssl_tls_version", "gsb_threat_type",
        "abuseipdb_isp", "abuseipdb_country_code",
    }

    def __init__(self, config: DNNConfig) -> None:
        self.config = config
        self.scaler: StandardScaler | None = None
        self.feature_names: list[str] = []

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def prepare(
        self,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """
        Load all three splits and apply preprocessing.

        Returns:
            X_train, y_train, X_val, y_val, X_test, y_test
            All as float32 numpy arrays for TensorFlow compatibility.
        """
        data_dir = Path(self.config.paths.data_dir)

        train_df = pd.read_parquet(data_dir / "train" / "train.parquet")
        val_df   = pd.read_parquet(data_dir / "val"   / "val.parquet")
        test_df  = pd.read_parquet(data_dir / "test"  / "test.parquet")

        logger.info(
            "Loaded splits – train: %d, val: %d, test: %d",
            len(train_df), len(val_df), len(test_df),
        )

        X_train, y_train = self._split_xy(train_df)
        X_val,   y_val   = self._split_xy(val_df)
        X_test,  y_test  = self._split_xy(test_df)

        # Update config input_dim from actual data
        self.config.architecture.input_dim = X_train.shape[1]
        logger.info("Input dimension: %d features", X_train.shape[1])

        # Missing value imputation (median on train, applied to all)
        X_train, X_val, X_test = self._impute(X_train, X_val, X_test)

        # StandardScaler – fit on train only
        self.scaler = StandardScaler()
        X_train = self.scaler.fit_transform(X_train).astype(np.float32)
        X_val   = self.scaler.transform(X_val).astype(np.float32)
        X_test  = self.scaler.transform(X_test).astype(np.float32)

        y_train = y_train.astype(np.float32)
        y_val   = y_val.astype(np.float32)
        y_test  = y_test.astype(np.float32)

        logger.info(
            "Class distribution (train) – phishing: %d, legit: %d",
            int(y_train.sum()), int((y_train == 0).sum()),
        )
        return X_train, y_train, X_val, y_val, X_test, y_test

    def get_class_weights(self, y_train: np.ndarray) -> dict[int, float]:
        """
        Compute balanced class weights for tf.Model.fit(class_weight=...).

        Returns:
            {0: weight_legitimate, 1: weight_phishing}
        """
        classes = np.array([0, 1])
        weights = compute_class_weight(
            class_weight="balanced",
            classes=classes,
            y=y_train,
        )
        cw = {int(c): float(w) for c, w in zip(classes, weights)}
        logger.info("Class weights: %s", cw)
        return cw

    def save_scaler(self) -> Path:
        """Persist the fitted StandardScaler for use in Prediction Service."""
        if self.scaler is None:
            raise RuntimeError("Call prepare() before save_scaler()")
        out = Path(self.config.paths.scaler_dir) / self.config.paths.scaler_name
        out.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.scaler, out)
        logger.info("Scaler saved to %s", out)
        return out

    def load_scaler(self, path: str | Path | None = None) -> StandardScaler:
        """Load a previously fitted scaler from disk."""
        if path is None:
            path = Path(self.config.paths.scaler_dir) / self.config.paths.scaler_name
        self.scaler = joblib.load(path)
        return self.scaler

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _split_xy(
        self, df: pd.DataFrame
    ) -> tuple[np.ndarray, np.ndarray]:
        """Separate feature matrix from label vector."""
        feature_cols = [
            c for c in df.columns
            if c not in self._META_COLS and df[c].dtype in (np.float64, np.float32, np.int64, np.int32, bool)
        ]
        self.feature_names = feature_cols
        X = df[feature_cols].values.astype(np.float64)
        y = df["label"].values.astype(np.float64)
        return X, y

    def _impute(
        self,
        X_train: np.ndarray,
        X_val: np.ndarray,
        X_test: np.ndarray,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """
        Median imputation: fit on train, apply to all.
        Handles NaN values introduced by failed WHOIS/SSL/HTML extractors.
        """
        train_medians = np.nanmedian(X_train, axis=0)
        # Replace remaining NaN in medians with 0 (for columns fully missing)
        train_medians = np.where(np.isnan(train_medians), 0.0, train_medians)

        def _fill(X: np.ndarray) -> np.ndarray:
            X = X.copy()
            nan_mask = np.isnan(X)
            X[nan_mask] = np.take(train_medians, np.where(nan_mask)[1])
            return X

        return _fill(X_train), _fill(X_val), _fill(X_test)
