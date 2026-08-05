"""
PhishGuard – DNN Trainer
==========================
Orchestrates the complete DNN training pipeline:
  1. Set random seeds for reproducibility
  2. Build + compile the model
  3. Train with callbacks
  4. Save model + scaler + config
  5. (Optional) Optuna hyperparameter search

Architecture decisions:
  Reproducibility strategy:
    TensorFlow's GPU kernels have non-deterministic operations by default.
    We use tf.config.experimental.enable_op_determinism() (TF ≥ 2.9) to
    enforce determinism at the cost of ~10% slower GPU throughput.
    For CPU-only training (tabular data, small feature count), this is free.

  Mixed precision:
    NOT enabled here. Mixed precision (float16) benefits large matrix ops
    (ResNets, Transformers) but tabular DNNs are too small to benefit, and
    the precision loss can hurt ROC-AUC on imbalanced datasets.

  Optuna integration:
    Each Optuna trial creates a fresh model instance, trains for a short
    epoch budget, and reports val_auc to the study. The study is created
    with SQLite storage so trials survive process crashes (useful for long
    overnight searches on modest hardware).

  Why not Keras Tuner?
    Optuna is chosen over Keras Tuner because:
    - Pruning (MedianPruner) stops bad trials early, saving ~40% search time
    - The same framework is used for XGBoost / LightGBM / CatBoost tuning,
      giving a unified experiment interface
    - Better integration with the research logging infrastructure (MLflow-like)
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any

import numpy as np
import optuna
import tensorflow as tf

from ml.dnn.architecture.dnn_model import build_dnn, compile_dnn, build_callbacks
from ml.dnn.dnn_config import DNNConfig, DNNArchitectureConfig
from ml.dnn.training.dnn_data_prep import DNNDataPreparator

logger = logging.getLogger(__name__)


def set_seeds(seed: int = 42) -> None:
    """Set all random seeds for full reproducibility."""
    os.environ["PYTHONHASHSEED"] = str(seed)
    import random
    random.seed(seed)
    np.random.seed(seed)
    tf.random.set_seed(seed)
    try:
        tf.config.experimental.enable_op_determinism()
    except AttributeError:
        pass  # TF < 2.9 – best-effort reproducibility


class DNNTrainer:
    """
    Manages the full DNN training cycle.

    Usage:
        trainer = DNNTrainer(config)
        history = trainer.train()                    # standard training
        best_params = trainer.tune(n_trials=20)      # Optuna search
    """

    def __init__(self, config: DNNConfig) -> None:
        self.config = config
        self.run_id = str(uuid.uuid4())[:8]
        self.model: tf.keras.Model | None = None
        self.history: Any = None

    # ------------------------------------------------------------------
    # Standard training
    # ------------------------------------------------------------------

    def train(
        self,
        X_train: np.ndarray | None = None,
        y_train: np.ndarray | None = None,
        X_val:   np.ndarray | None = None,
        y_val:   np.ndarray | None = None,
        class_weights: dict[int, float] | None = None,
    ) -> Any:
        """
        Full training run with callbacks.

        If X_train is None, loads data from config paths automatically.

        Args:
            X_train, y_train: Training data (or None to load from disk).
            X_val,   y_val:   Validation data (or None to load from disk).
            class_weights:    {0: w0, 1: w1} or None.

        Returns:
            Keras History object with epoch-level metrics.
        """
        set_seeds(self.config.training.random_seed)

        # --- Data ---
        if X_train is None:
            prep = DNNDataPreparator(self.config)
            X_train, y_train, X_val, y_val, _, _ = prep.prepare()
            prep.save_scaler()

            if (
                class_weights is None
                and self.config.training.balancing_strategy == "class_weight"
            ):
                class_weights = prep.get_class_weights(y_train)

        # --- Build model ---
        self.model = build_dnn(self.config.architecture)
        compile_dnn(
            self.model,
            learning_rate=self.config.training.learning_rate,
            optimizer_name=self.config.training.optimizer,
            loss=self.config.training.loss,
        )
        logger.info("Model summary:\n%s", self._model_summary())

        # --- Callbacks ---
        callbacks = build_callbacks(self.config, run_id=self.run_id)

        # --- Train ---
        logger.info("Training started (run_id=%s) …", self.run_id)
        t0 = time.monotonic()

        self.history = self.model.fit(
            X_train, y_train,
            validation_data=(X_val, y_val),
            epochs=self.config.training.epochs,
            batch_size=self.config.training.batch_size,
            class_weight=class_weights,
            callbacks=callbacks,
            verbose=1,
        )

        elapsed = time.monotonic() - t0
        best_epoch = int(np.argmax(self.history.history["val_auc"])) + 1
        best_val_auc = float(np.max(self.history.history["val_auc"]))

        logger.info(
            "Training complete in %.1f s — best epoch: %d, best val_auc: %.4f",
            elapsed, best_epoch, best_val_auc,
        )

        # --- Save ---
        self._save_artifacts()
        return self.history

    # ------------------------------------------------------------------
    # Optuna hyperparameter search
    # ------------------------------------------------------------------

    def tune(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        class_weights: dict[int, float] | None = None,
    ) -> dict[str, Any]:
        """
        Optuna hyperparameter search over architecture + training params.

        Uses MedianPruner: if a trial's val_auc at epoch N is below the median
        of all completed trials at epoch N, the trial is killed early.

        Args:
            X_train, y_train: Scaled training data.
            X_val,   y_val:   Scaled validation data.
            class_weights:    Optional class weights for imbalanced datasets.

        Returns:
            dict of best hyperparameters.
        """
        tc = self.config.tuning
        db_path = Path(self.config.paths.logs_dir) / "optuna_dnn.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)

        study = optuna.create_study(
            direction=tc.direction,
            study_name=f"dnn_phishguard_{self.run_id}",
            storage=f"sqlite:///{db_path}",
            load_if_exists=True,
            pruner=optuna.pruners.MedianPruner(n_startup_trials=5, n_warmup_steps=5),
        )

        def objective(trial: optuna.Trial) -> float:
            set_seeds(self.config.training.random_seed + trial.number)

            # --- Sample hyperparameters ---
            lr = trial.suggest_float("learning_rate", tc.learning_rate_low, tc.learning_rate_high, log=True)
            batch_size = trial.suggest_categorical("batch_size", tc.batch_sizes)
            layer_config_idx = trial.suggest_categorical("layer_config_idx", list(range(len(tc.layer_configs))))
            layers_cfg = tc.layer_configs[layer_config_idx]
            dropout = trial.suggest_categorical("dropout_rate", tc.dropout_rates)
            l2_val = trial.suggest_categorical("l2", tc.l2_values)

            arch = DNNArchitectureConfig(
                input_dim=X_train.shape[1],
                layers=layers_cfg,
                dropout_rate=dropout,
                kernel_regularizer_l2=l2_val,
            )
            model = compile_dnn(
                build_dnn(arch),
                learning_rate=lr,
                optimizer_name=self.config.training.optimizer,
                loss=self.config.training.loss,
            )

            optuna_cb = optuna.integration.TFKerasPruningCallback(trial, "val_auc")

            hist = model.fit(
                X_train, y_train,
                validation_data=(X_val, y_val),
                epochs=30,           # short budget for tuning
                batch_size=batch_size,
                class_weight=class_weights,
                callbacks=[
                    tf.keras.callbacks.EarlyStopping(
                        monitor="val_auc", patience=8, mode="max",
                        restore_best_weights=True,
                    ),
                    optuna_cb,
                ],
                verbose=0,
            )

            return float(max(hist.history["val_auc"]))

        logger.info(
            "Starting Optuna search: %d trials, timeout=%ds",
            tc.n_trials, tc.timeout_seconds,
        )
        study.optimize(objective, n_trials=tc.n_trials, timeout=tc.timeout_seconds)

        best = study.best_params
        logger.info("Best hyperparameters: %s", best)
        logger.info("Best val_auc: %.4f", study.best_value)

        # Apply best params to config and retrain at full epoch budget
        self._apply_best_params(best)
        logger.info("Retraining with best hyperparameters at full epoch budget …")
        self.train(X_train, y_train, X_val, y_val, class_weights)

        return best

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _save_artifacts(self) -> None:
        """Save model, config, and training history."""
        if self.model is None:
            return
        model_dir = Path(self.config.paths.model_dir)
        model_dir.mkdir(parents=True, exist_ok=True)

        # Model (.keras format)
        model_path = model_dir / self.config.paths.best_model_name
        self.model.save(str(model_path))
        logger.info("Model saved: %s", model_path)

        # Config JSON
        config_path = model_dir / self.config.paths.config_name
        self.config.save(config_path)
        logger.info("Config saved: %s", config_path)

    def _apply_best_params(self, params: dict[str, Any]) -> None:
        """Update DNNConfig with Optuna best params."""
        if "learning_rate" in params:
            self.config.training.learning_rate = params["learning_rate"]
        if "batch_size" in params:
            self.config.training.batch_size = params["batch_size"]
        if "dropout_rate" in params:
            self.config.architecture.dropout_rate = params["dropout_rate"]
        if "l2" in params:
            self.config.architecture.kernel_regularizer_l2 = params["l2"]
        if "layer_config_idx" in params:
            idx = params["layer_config_idx"]
            self.config.architecture.layers = self.config.tuning.layer_configs[idx]

    def _model_summary(self) -> str:
        """Return model summary as a string (for logging)."""
        import io
        buf = io.StringIO()
        self.model.summary(print_fn=lambda x: buf.write(x + "\n"))
        return buf.getvalue()
