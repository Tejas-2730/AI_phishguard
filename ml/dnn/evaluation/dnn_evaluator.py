"""
PhishGuard – DNN Evaluator
============================
Computes publication-quality evaluation metrics and generates all research plots.

Metrics computed:
  Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC

Plots generated:
  1. Confusion Matrix (normalized + raw counts)
  2. ROC Curve with AUC annotation
  3. Precision-Recall Curve with AP annotation
  4. Training Loss Curve
  5. Training Accuracy Curve
  6. Combined metric comparison bar chart (for multi-model research table)

Architecture decisions:
  - All metrics computed from the TEST set (not validation). Validation is
    used ONLY for model selection (EarlyStopping); test is held out until
    final evaluation and is never touched during training or tuning.
  - Plots use matplotlib (not Plotly) for static publication-ready figures.
    Plotly figures are generated separately for the React dashboard.
  - Figure DPI=150 matches the minimum resolution for IEEE/ACM paper figures.
  - Classification threshold defaults to 0.5. Optimal threshold
    (by F1 maximization) is computed and returned in EvaluationReport
    for comparison.
  - Results are stored in the model_evaluations PostgreSQL table via
    DNNModelRegistry.save_evaluation().
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
    average_precision_score,
)

logger = logging.getLogger(__name__)


@dataclass
class EvaluationReport:
    """Complete evaluation results – JSON-serializable for DB storage."""
    model_name: str = "dnn"
    model_version: str = ""
    # Core metrics (threshold=0.5)
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    roc_auc: float = 0.0
    pr_auc: float = 0.0
    # Optimal threshold by F1
    optimal_threshold: float = 0.5
    f1_at_optimal: float = 0.0
    # Counts
    test_samples: int = 0
    phishing_samples: int = 0
    legitimate_samples: int = 0
    # Structured outputs (stored as JSON)
    confusion_matrix: list[list[int]] = field(default_factory=list)
    classification_report_dict: dict[str, Any] = field(default_factory=dict)
    # Metadata
    training_epochs: int = 0
    training_time_seconds: float = 0.0
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)
        logger.info("Evaluation report saved to %s", path)

    def print_summary(self) -> None:
        sep = "=" * 55
        print(f"\n{sep}")
        print(f"  PhishGuard DNN – Evaluation Report  ({self.model_version})")
        print(sep)
        print(f"  Test samples    : {self.test_samples:,}")
        print(f"  Phishing        : {self.phishing_samples:,}")
        print(f"  Legitimate      : {self.legitimate_samples:,}")
        print(f"{'-'*55}")
        print(f"  Accuracy        : {self.accuracy:.4f}")
        print(f"  Precision       : {self.precision:.4f}")
        print(f"  Recall          : {self.recall:.4f}")
        print(f"  F1 Score        : {self.f1_score:.4f}")
        print(f"  ROC-AUC         : {self.roc_auc:.4f}")
        print(f"  PR-AUC          : {self.pr_auc:.4f}")
        print(f"{'-'*55}")
        print(f"  Optimal thresh  : {self.optimal_threshold:.4f}")
        print(f"  F1 @ optimal    : {self.f1_at_optimal:.4f}")
        print(f"{sep}\n")


class DNNEvaluator:
    """
    Evaluates a trained DNN on the test set and generates all research outputs.

    Usage:
        evaluator = DNNEvaluator(config)
        report = evaluator.evaluate(model, X_test, y_test, history)
        evaluator.generate_plots(model, X_test, y_test, history)
    """

    def __init__(self, config) -> None:
        self.config = config
        self.plots_dir = Path(config.paths.plots_dir)
        self.reports_dir = Path(config.paths.reports_dir)
        self.plots_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def evaluate(
        self,
        model,
        X_test: np.ndarray,
        y_test: np.ndarray,
        history: Any = None,
        version: str = "1.0.0",
        training_time: float = 0.0,
    ) -> EvaluationReport:
        """
        Compute all evaluation metrics on the test set.

        Args:
            model:         Trained Keras model.
            X_test:        Scaled test features.
            y_test:        Ground truth labels (0/1).
            history:       Keras History object (for epoch count).
            version:       Model version string.
            training_time: Wall-clock training time in seconds.

        Returns:
            EvaluationReport dataclass.
        """
        y_prob = model.predict(X_test, verbose=0).flatten()
        y_pred = (y_prob >= 0.5).astype(int)

        # Core metrics at threshold=0.5
        acc   = accuracy_score(y_test, y_pred)
        prec  = precision_score(y_test, y_pred, zero_division=0)
        rec   = recall_score(y_test, y_pred, zero_division=0)
        f1    = f1_score(y_test, y_pred, zero_division=0)
        roc   = roc_auc_score(y_test, y_prob)
        pr    = average_precision_score(y_test, y_prob)

        # Optimal threshold (maximize F1 over probability thresholds)
        precs_curve, recs_curve, thresholds = precision_recall_curve(y_test, y_prob)
        f1_scores = 2 * precs_curve * recs_curve / np.maximum(precs_curve + recs_curve, 1e-9)
        optimal_idx = int(np.argmax(f1_scores[:-1]))
        optimal_threshold = float(thresholds[optimal_idx])
        f1_optimal = float(f1_scores[optimal_idx])

        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred).tolist()
        cr = classification_report(y_test, y_pred, target_names=["legitimate", "phishing"], output_dict=True)

        epochs = len(history.history["loss"]) if history else 0

        report = EvaluationReport(
            model_name="dnn",
            model_version=version,
            accuracy=float(acc),
            precision=float(prec),
            recall=float(rec),
            f1_score=float(f1),
            roc_auc=float(roc),
            pr_auc=float(pr),
            optimal_threshold=optimal_threshold,
            f1_at_optimal=f1_optimal,
            test_samples=len(y_test),
            phishing_samples=int(y_test.sum()),
            legitimate_samples=int((y_test == 0).sum()),
            confusion_matrix=cm,
            classification_report_dict=cr,
            training_epochs=epochs,
            training_time_seconds=training_time,
        )

        report.print_summary()
        report.save(self.reports_dir / "dnn_evaluation_report.json")
        return report

    def generate_plots(
        self,
        model,
        X_test: np.ndarray,
        y_test: np.ndarray,
        history: Any,
        version: str = "1.0.0",
    ) -> dict[str, Path]:
        """Generate all publication-quality plots and return their paths."""
        y_prob = model.predict(X_test, verbose=0).flatten()
        y_pred = (y_prob >= 0.5).astype(int)
        paths: dict[str, Path] = {}

        paths["confusion_matrix"] = self._plot_confusion_matrix(y_test, y_pred)
        paths["roc_curve"]        = self._plot_roc_curve(y_test, y_prob)
        paths["pr_curve"]         = self._plot_pr_curve(y_test, y_prob)
        if history:
            paths["loss_curve"]       = self._plot_loss_curve(history)
            paths["accuracy_curve"]   = self._plot_accuracy_curve(history)

        logger.info("Plots saved: %s", {k: str(v) for k, v in paths.items()})
        return paths

    # ------------------------------------------------------------------
    # Private plot helpers
    # ------------------------------------------------------------------

    def _plot_confusion_matrix(self, y_true: np.ndarray, y_pred: np.ndarray) -> Path:
        cm = confusion_matrix(y_true, y_pred)
        cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True)

        fig, axes = plt.subplots(1, 2, figsize=(12, 5))
        for ax, data, title, fmt in zip(
            axes,
            [cm, cm_norm],
            ["Confusion Matrix (Counts)", "Confusion Matrix (Normalized)"],
            ["d", ".2f"],
        ):
            im = ax.imshow(data, cmap="Blues")
            ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
            ax.set_xticklabels(["Legitimate", "Phishing"])
            ax.set_yticklabels(["Legitimate", "Phishing"])
            ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
            ax.set_title(title)
            for i in range(2):
                for j in range(2):
                    ax.text(j, i, format(data[i, j], fmt), ha="center", va="center",
                            color="white" if data[i, j] > data.max() * 0.5 else "black")
            plt.colorbar(im, ax=ax)

        plt.tight_layout()
        path = self.plots_dir / "confusion_matrix.png"
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.close()
        return path

    def _plot_roc_curve(self, y_true: np.ndarray, y_prob: np.ndarray) -> Path:
        fpr, tpr, _ = roc_curve(y_true, y_prob)
        auc = roc_auc_score(y_true, y_prob)

        fig, ax = plt.subplots(figsize=(7, 6))
        ax.plot(fpr, tpr, lw=2, label=f"DNN (AUC = {auc:.4f})", color="#3F51B5")
        ax.plot([0, 1], [0, 1], lw=1, linestyle="--", color="gray", label="Random")
        ax.set_xlabel("False Positive Rate"); ax.set_ylabel("True Positive Rate")
        ax.set_title("ROC Curve – PhishGuard DNN")
        ax.legend(loc="lower right"); ax.grid(alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / "roc_curve.png"
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.close()
        return path

    def _plot_pr_curve(self, y_true: np.ndarray, y_prob: np.ndarray) -> Path:
        prec, rec, _ = precision_recall_curve(y_true, y_prob)
        ap = average_precision_score(y_true, y_prob)

        fig, ax = plt.subplots(figsize=(7, 6))
        ax.plot(rec, prec, lw=2, label=f"DNN (AP = {ap:.4f})", color="#E91E63")
        baseline = y_true.mean()
        ax.axhline(baseline, linestyle="--", color="gray", label=f"Baseline ({baseline:.2f})")
        ax.set_xlabel("Recall"); ax.set_ylabel("Precision")
        ax.set_title("Precision-Recall Curve – PhishGuard DNN")
        ax.legend(); ax.grid(alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / "pr_curve.png"
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.close()
        return path

    def _plot_loss_curve(self, history: Any) -> Path:
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.plot(history.history["loss"], label="Train Loss", color="#3F51B5")
        ax.plot(history.history["val_loss"], label="Val Loss", color="#F44336")
        ax.set_xlabel("Epoch"); ax.set_ylabel("Binary Crossentropy")
        ax.set_title("Training and Validation Loss")
        ax.legend(); ax.grid(alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / "loss_curve.png"
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.close()
        return path

    def _plot_accuracy_curve(self, history: Any) -> Path:
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.plot(history.history["accuracy"], label="Train Acc", color="#3F51B5")
        ax.plot(history.history["val_accuracy"], label="Val Acc", color="#4CAF50")
        ax.plot(history.history["val_auc"], label="Val AUC", color="#FF9800", linestyle="--")
        ax.set_xlabel("Epoch"); ax.set_ylabel("Score")
        ax.set_title("Training Metrics Over Epochs")
        ax.legend(); ax.grid(alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / "accuracy_curve.png"
        plt.savefig(path, dpi=150, bbox_inches="tight")
        plt.close()
        return path
