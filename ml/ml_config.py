"""
PhishGuard – ML Pipeline Configuration
========================================
Dataclass-based configuration for Random Forest, XGBoost,
preprocessing, evaluation, and the model registry.

Kept separate from DNN config (ml/dnn/dnn_config.py) so each pipeline
can be tuned independently without coupling.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


# ---------------------------------------------------------------------------
# Preprocessing
# ---------------------------------------------------------------------------

@dataclass
class PreprocessingConfig:
    imputation_strategy: str = "median"          # mean | median | most_frequent | constant
    scaler: str = "standard"                      # standard | minmax | robust | none
    outlier_method: str = "iqr"                   # iqr | zscore | none
    outlier_threshold: float = 3.0                # z-score threshold or IQR multiplier
    variance_threshold: float = 0.0               # drop zero-variance features
    correlation_threshold: float = 0.95           # drop features correlated > this


# ---------------------------------------------------------------------------
# Feature selection
# ---------------------------------------------------------------------------

@dataclass
class FeatureSelectionConfig:
    method: str = "mutual_info"                   # mutual_info | rfe | xgb_importance | none
    top_k_features: int = 30                      # -1 = use all features
    rfe_step: int = 1                             # features removed per RFE iteration
    rfe_cv: int = 5                               # CV folds for RFECV


# ---------------------------------------------------------------------------
# Random Forest
# ---------------------------------------------------------------------------

@dataclass
class RFConfig:
    # Fixed params
    n_jobs: int = -1
    random_state: int = 42
    class_weight: str = "balanced"
    # Default hyperparameters (overridden by tuning)
    n_estimators: int = 300
    max_depth: int | None = None
    min_samples_split: int = 2
    min_samples_leaf: int = 1
    max_features: str = "sqrt"
    # RandomizedSearchCV
    n_iter: int = 30
    cv_folds: int = 5
    scoring: str = "roc_auc"
    verbose: int = 1


# ---------------------------------------------------------------------------
# XGBoost
# ---------------------------------------------------------------------------

@dataclass
class XGBConfig:
    # Fixed params
    use_label_encoder: bool = False
    eval_metric: str = "auc"
    tree_method: str = "hist"                     # hist = fast, gpu_hist = GPU
    random_state: int = 42
    n_jobs: int = -1
    # Default hyperparameters (overridden by Optuna)
    n_estimators: int = 500
    learning_rate: float = 0.05
    max_depth: int = 6
    subsample: float = 0.8
    colsample_bytree: float = 0.8
    gamma: float = 0.0
    reg_alpha: float = 0.0
    reg_lambda: float = 1.0
    min_child_weight: int = 1
    scale_pos_weight: float = 1.0                 # set from class ratio at runtime
    # Early stopping
    early_stopping_rounds: int = 30
    # Optuna
    n_trials: int = 40
    optuna_timeout: int = 3600
    cv_folds: int = 5


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

@dataclass
class EvaluationConfig:
    threshold: float = 0.5                        # classification threshold
    cv_folds: int = 5
    metrics: list[str] = field(default_factory=lambda: [
        "accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc",
        "fpr", "fnr",
    ])
    plots_dir: str = "ml/outputs/plots"
    reports_dir: str = "ml/outputs/reports"
    figure_dpi: int = 150


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

@dataclass
class RegistryConfig:
    base_dir: str = "models"
    rf_dir: str = "models/random_forest"
    xgb_dir: str = "models/xgboost"
    ensemble_dir: str = "models/ensemble"
    metadata_file: str = "models/registry.json"


# ---------------------------------------------------------------------------
# Root ML config
# ---------------------------------------------------------------------------

@dataclass
class MLConfig:
    random_seed: int = 42
    preprocessing: PreprocessingConfig = field(default_factory=PreprocessingConfig)
    feature_selection: FeatureSelectionConfig = field(default_factory=FeatureSelectionConfig)
    random_forest: RFConfig = field(default_factory=RFConfig)
    xgboost: XGBConfig = field(default_factory=XGBConfig)
    evaluation: EvaluationConfig = field(default_factory=EvaluationConfig)
    registry: RegistryConfig = field(default_factory=RegistryConfig)

    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(asdict(self), f, indent=2)

    @classmethod
    def load(cls, path: str | Path) -> "MLConfig":
        with open(path) as f:
            d = json.load(f)
        return cls(
            random_seed=d.get("random_seed", 42),
            preprocessing=PreprocessingConfig(**d.get("preprocessing", {})),
            feature_selection=FeatureSelectionConfig(**d.get("feature_selection", {})),
            random_forest=RFConfig(**d.get("random_forest", {})),
            xgboost=XGBConfig(**d.get("xgboost", {})),
            evaluation=EvaluationConfig(**d.get("evaluation", {})),
            registry=RegistryConfig(**d.get("registry", {})),
        )

    @classmethod
    def default(cls) -> "MLConfig":
        return cls()
