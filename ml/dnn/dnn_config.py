"""
PhishGuard – DNN Configuration
================================
All hyperparameters, paths, and training settings for the DNN pipeline.

Architecture decisions:
  - Dataclass (not dict) for type safety and IDE autocomplete.
  - Separate DNNArchitectureConfig, DNNTrainingConfig, and DNNTuningConfig
    so researchers can swap training settings without touching the architecture.
  - Paths are relative to project root so the config is portable across
    environments (local, Docker, CI). Resolved to absolute at runtime by
    DNNConfig.resolve_paths().
  - class_weight is None by default; the pipeline sets it from training data
    if balancing_strategy='class_weight'. This keeps the config clean.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional


@dataclass
class DNNArchitectureConfig:
    """Feed-forward network topology."""
    input_dim: int = 50                     # set at runtime from feature count
    layers: list[int] = field(default_factory=lambda: [128, 64, 32])
    dropout_rate: float = 0.3
    use_batch_norm: bool = True
    activation: str = "relu"
    output_activation: str = "sigmoid"
    kernel_initializer: str = "he_normal"   # better than glorot for ReLU
    kernel_regularizer_l2: float = 1e-4     # L2 weight decay


@dataclass
class DNNTrainingConfig:
    """Training loop settings."""
    epochs: int = 100
    batch_size: int = 256
    learning_rate: float = 1e-3
    optimizer: str = "adam"                 # adam | sgd | rmsprop
    loss: str = "binary_crossentropy"
    metrics: list[str] = field(default_factory=lambda: [
        "accuracy", "precision", "recall", "auc"
    ])
    # EarlyStopping
    early_stopping_patience: int = 15
    early_stopping_monitor: str = "val_auc"
    early_stopping_mode: str = "max"
    # ReduceLROnPlateau
    reduce_lr_patience: int = 7
    reduce_lr_factor: float = 0.5
    reduce_lr_min_lr: float = 1e-6
    # Class balancing
    balancing_strategy: str = "class_weight"  # class_weight | smote | none
    random_seed: int = 42


@dataclass
class DNNTuningConfig:
    """Optuna hyperparameter search bounds."""
    n_trials: int = 30
    timeout_seconds: int = 3600            # 1 hour max search
    direction: str = "maximize"
    metric: str = "val_auc"
    # Search ranges
    learning_rate_low: float = 1e-5
    learning_rate_high: float = 1e-2
    batch_sizes: list[int] = field(default_factory=lambda: [64, 128, 256, 512])
    layer_configs: list[list[int]] = field(default_factory=lambda: [
        [64, 32],
        [128, 64],
        [128, 64, 32],
        [256, 128, 64],
        [256, 128, 64, 32],
    ])
    dropout_rates: list[float] = field(default_factory=lambda: [0.1, 0.2, 0.3, 0.4, 0.5])
    l2_values: list[float] = field(default_factory=lambda: [1e-5, 1e-4, 1e-3])


@dataclass
class DNNPathsConfig:
    """File system paths (relative to project root)."""
    data_dir: str = "data/datasets"
    model_dir: str = "ml/dnn/registry/models"
    scaler_dir: str = "ml/dnn/registry/scalers"
    logs_dir: str = "ml/logs/dnn"
    outputs_dir: str = "ml/outputs"
    plots_dir: str = "ml/outputs/plots/dnn"
    reports_dir: str = "ml/outputs/reports/dnn"
    shap_dir: str = "ml/outputs/shap/dnn"
    best_model_name: str = "dnn_best.keras"
    scaler_name: str = "dnn_scaler.joblib"
    config_name: str = "dnn_config.json"


@dataclass
class DNNConfig:
    """Root DNN configuration – all sub-configs composed here."""
    architecture: DNNArchitectureConfig = field(default_factory=DNNArchitectureConfig)
    training: DNNTrainingConfig = field(default_factory=DNNTrainingConfig)
    tuning: DNNTuningConfig = field(default_factory=DNNTuningConfig)
    paths: DNNPathsConfig = field(default_factory=DNNPathsConfig)

    def save(self, path: str | Path) -> None:
        """Serialize config to JSON for experiment reproducibility."""
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(asdict(self), f, indent=2)

    @classmethod
    def load(cls, path: str | Path) -> "DNNConfig":
        """Restore config from JSON."""
        with open(path) as f:
            data = json.load(f)
        return cls(
            architecture=DNNArchitectureConfig(**data["architecture"]),
            training=DNNTrainingConfig(**data["training"]),
            tuning=DNNTuningConfig(**data["tuning"]),
            paths=DNNPathsConfig(**data["paths"]),
        )

    def resolve_paths(self, root: str | Path = ".") -> None:
        """Convert relative paths to absolute using project root."""
        root = Path(root).resolve()
        for attr in vars(self.paths):
            val = getattr(self.paths, attr)
            if isinstance(val, str) and "/" in val:
                abs_path = root / val
                abs_path.mkdir(parents=True, exist_ok=True)
                setattr(self.paths, attr, str(abs_path))
