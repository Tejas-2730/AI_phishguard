"""
PhishGuard – Model Evaluator
===============================
Computes publication-quality metrics and generates all research figures
for Random Forest, XGBoost, and any sklearn-compatible estimator.

Metrics computed:
  Accuracy · Precision · Recall · F1 · ROC-AUC · PR-AUC
  False Positive Rate · False Negative Rate
  Confusion Matrix · Classification Report

Plots generated (saved as PNG at 150 DPI):
  1. Confusion Matrix         (normalized + raw counts, side by side)
  2. ROC Curve                (with AUC annotation)
  3. Precision-Recall Curve   (with AP annotation)
  4. Feature Importance Bar   (top 20 features, horizontal bars)
  5. Model Comparison Bar     (all models side by side, all metrics)
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

from ml.ml_config import MLConfig

logger = logging.getLogger(__name__)


@dataclass
class EvaluationReport:
    """Complete evaluation results – JSON-serialisable for DB + research paper."""
    model_name: str = ""
    model_version: str = "1.0.0"
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    roc_auc: float = 0.0
    pr_auc: float = 0.0
    fpr: float = 0.0                  # False Positive Rate at threshold
    fnr: float = 0.0                  # False Negative Rate at threshold
    optimal_threshold: float = 0.5
    f1_at_optimal: float = 0.0
    test_samples: int = 0
    phishing_count: int = 0
    legitimate_count: int = 0
    confusion_matrix: list[list[int]] = field(default_factory=list)
    classification_report_dict: dict[str, Any] = field(default_factory=dict)
    training_time_s: float = 0.0
    cv_auc_mean: float = 0.0
    cv_auc_std: float = 0.0
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)
        logger.info("Evaluation report → %s", path)

    def print_summary(self) -> None:
        sep = "=" * 55
        print(f"\n{sep}")
        print(f"  {self.model_name} – Evaluation ({self.model_version})")
        print(sep)
        print(f"  Test samples : {self.test_samples:,}  "
              f"(phishing: {self.phishing_count}, legit: {self.legitimate_count})")
        print(f"  Accuracy     : {self.accuracy:.4f}")
        print(f"  Precision    : {self.precision:.4f}")
        print(f"  Recall       : {self.recall:.4f}")
        print(f"  F1 Score     : {self.f1:.4f}")
        print(f"  ROC-AUC      : {self.roc_auc:.4f}")
        print(f"  PR-AUC       : {self.pr_auc:.4f}")
        print(f"  FPR          : {self.fpr:.4f}")
        print(f"  FNR          : {self.fnr:.4f}")
        print(f"  CV AUC       : {self.cv_auc_mean:.4f} ± {self.cv_auc_std:.4f}")
        print(sep + "\n")


class ModelEvaluator:
    """
    Evaluates any sklearn-compatible binary classifier on the test set.

    Usage:
        evaluator = ModelEvaluator(config)
        report = evaluator.evaluate(model, X_test, y_test, model_name="XGBoost")
        evaluator.generate_plots(model, X_test, y_test, feature_names)
    """

    def __init__(self, config: MLConfig) -> None:
        self.config = config
        self.plots_dir   = Path(config.evaluation.plots_dir)
        self.reports_dir = Path(config.evaluation.reports_dir)
        self.plots_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def evaluate(
        self,
        model: Any,
        X_test: np.ndarray,
        y_test: np.ndarray,
        model_name: str = "model",
        version: str = "1.0.0",
        training_time_s: float = 0.0,
        cv_auc_mean: float = 0.0,
        cv_auc_std: float = 0.0,
    ) -> EvaluationReport:
        """
        Compute all evaluation metrics on the test set.

        Args:
            model:           Trained sklearn-compatible estimator.
            X_test:          Preprocessed test feature matrix.
            y_test:          Ground truth binary labels.
            model_name:      Identifier for logging + plots.
            version:         Model version string.
            training_time_s: Wall-clock training time in seconds.

        Returns:
            EvaluationReport dataclass.
        """
        y_prob = model.predict_proba(X_test)[:, 1]
        thr    = self.config.evaluation.threshold
        y_pred = (y_prob >= thr).astype(int)

        # Core metrics
        acc  = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec  = recall_score(y_test, y_pred, zero_division=0)
        f1   = f1_score(y_test, y_pred, zero_division=0)
        roc  = roc_auc_score(y_test, y_prob)
        pr   = average_precision_score(y_test, y_prob)

        # FPR / FNR at decision threshold
        cm     = confusion_matrix(y_test, y_pred)
        tn, fp, fn, tp = cm.ravel()
        fpr = float(fp / max(fp + tn, 1))
        fnr = float(fn / max(fn + tp, 1))

        # Optimal threshold (max F1 on PR curve)
        precs_c, recs_c, thrs_c = precision_recall_curve(y_test, y_prob)
        f1_scores = 2 * precs_c * recs_c / np.maximum(precs_c + recs_c, 1e-9)
        opt_idx  = int(np.argmax(f1_scores[:-1]))
        opt_thr  = float(thrs_c[opt_idx])
        f1_opt   = float(f1_scores[opt_idx])

        cr = classification_report(
            y_test, y_pred,
            target_names=["legitimate", "phishing"],
            output_dict=True,
        )

        report = EvaluationReport(
            model_name=model_name,
            model_version=version,
            accuracy=float(acc),
            precision=float(prec),
            recall=float(rec),
            f1=float(f1),
            roc_auc=float(roc),
            pr_auc=float(pr),
            fpr=fpr,
            fnr=fnr,
            optimal_threshold=opt_thr,
            f1_at_optimal=f1_opt,
            test_samples=len(y_test),
            phishing_count=int(y_test.sum()),
            legitimate_count=int((y_test == 0).sum()),
            confusion_matrix=cm.tolist(),
            classification_report_dict=cr,
            training_time_s=training_time_s,
            cv_auc_mean=cv_auc_mean,
            cv_auc_std=cv_auc_std,
        )
        report.print_summary()
        report.save(self.reports_dir / f"{model_name.lower().replace(' ','_')}_report.json")
        return report

    def generate_plots(
        self,
        model: Any,
        X_test: np.ndarray,
        y_test: np.ndarray,
        model_name: str = "model",
        feature_names: list[str] | None = None,
        feature_importances: dict[str, float] | None = None,
    ) -> dict[str, Path]:
        """Generate all research plots and return their file paths."""
        y_prob = model.predict_proba(X_test)[:, 1]
        thr    = self.config.evaluation.threshold
        y_pred = (y_prob >= thr).astype(int)
        safe   = model_name.lower().replace(" ", "_")
        paths: dict[str, Path] = {}

        paths["confusion_matrix"] = self._plot_confusion_matrix(y_test, y_pred, model_name, safe)
        paths["roc_curve"]        = self._plot_roc(y_test, y_prob, model_name, safe)
        paths["pr_curve"]         = self._plot_pr(y_test, y_prob, model_name, safe)
        if feature_importances:
            paths["feature_importance"] = self._plot_feature_importance(
                feature_importances, model_name, safe
            )
        logger.info("Plots saved for %s: %s", model_name,
                    {k: str(v) for k, v in paths.items()})
        return paths

    def generate_comparison_table(
        self,
        reports: list[EvaluationReport],
    ) -> Path:
        """
        Generate a publication-quality side-by-side comparison table as HTML.
        Also saves as CSV for LaTeX import.
        """
        rows = []
        for r in reports:
            rows.append({
                "Model":        r.model_name,
                "Accuracy":     f"{r.accuracy:.4f}",
                "Precision":    f"{r.precision:.4f}",
                "Recall":       f"{r.recall:.4f}",
                "F1":           f"{r.f1:.4f}",
                "ROC-AUC":      f"{r.roc_auc:.4f}",
                "PR-AUC":       f"{r.pr_auc:.4f}",
                "FPR":          f"{r.fpr:.4f}",
                "FNR":          f"{r.fnr:.4f}",
                "Train (s)":    f"{r.training_time_s:.1f}",
                "CV AUC":       f"{r.cv_auc_mean:.4f}±{r.cv_auc_std:.4f}",
            })

        import pandas as pd
        df = pd.DataFrame(rows)

        # CSV
        csv_path = self.reports_dir / "model_comparison.csv"
        df.to_csv(csv_path, index=False)

        # HTML
        html_path = self.reports_dir / "model_comparison.html"
        html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>PhishGuard – Model Comparison</title>
<style>body{{font-family:Arial,sans-serif;margin:40px;color:#333}}
h1{{color:#1a237e}}
table{{border-collapse:collapse;width:100%;font-size:.9em;margin-top:16px}}
th{{background:#283593;color:#fff;padding:10px 14px;text-align:left}}
td{{padding:8px 14px;border-bottom:1px solid #e0e0e0}}
tr:nth-child(even){{background:#f5f5f5}}
tr:hover{{background:#e8eaf6}}
.best{{font-weight:bold;color:#1b5e20}}</style></head><body>
<h1>PhishGuard – Model Comparison Table</h1>
{df.to_html(index=False, classes='', border=0)}
<p style="color:#999;font-size:.8em;margin-top:20px">
Generated by PhishGuard ML Pipeline</p></body></html>"""
        html_path.write_text(html, encoding="utf-8")

        # Bar chart
        self._plot_comparison_bar(reports)

        logger.info("Comparison table → %s (CSV + HTML)", csv_path)
        return html_path

    # ── Plot helpers ──────────────────────────────────────────────────────

    def _plot_confusion_matrix(
        self, y_true: np.ndarray, y_pred: np.ndarray,
        title: str, safe_name: str
    ) -> Path:
        cm      = confusion_matrix(y_true, y_pred)
        cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True)
        fig, axes = plt.subplots(1, 2, figsize=(12, 5))
        for ax, data, sub_title, fmt in zip(
            axes,
            [cm, cm_norm],
            ["Raw Counts", "Normalised"],
            ["d", ".2f"],
        ):
            im = ax.imshow(data, cmap="Blues")
            ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
            ax.set_xticklabels(["Legitimate", "Phishing"])
            ax.set_yticklabels(["Legitimate", "Phishing"])
            ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
            ax.set_title(f"{title} – Confusion Matrix ({sub_title})")
            for i in range(2):
                for j in range(2):
                    ax.text(j, i, format(data[i, j], fmt), ha="center", va="center",
                            color="white" if data[i, j] > data.max() * 0.5 else "black",
                            fontsize=12, fontweight="bold")
            plt.colorbar(im, ax=ax)
        plt.tight_layout()
        path = self.plots_dir / f"{safe_name}_confusion_matrix.png"
        plt.savefig(path, dpi=self.config.evaluation.figure_dpi, bbox_inches="tight")
        plt.close()
        return path

    def _plot_roc(
        self, y_true: np.ndarray, y_prob: np.ndarray,
        title: str, safe_name: str
    ) -> Path:
        fpr, tpr, _ = roc_curve(y_true, y_prob)
        auc = roc_auc_score(y_true, y_prob)
        fig, ax = plt.subplots(figsize=(7, 6))
        ax.plot(fpr, tpr, lw=2, label=f"{title} (AUC = {auc:.4f})", color="#3F51B5")
        ax.plot([0, 1], [0, 1], lw=1, ls="--", color="gray", label="Random (0.5)")
        ax.set_xlabel("False Positive Rate"); ax.set_ylabel("True Positive Rate")
        ax.set_title(f"ROC Curve – {title}")
        ax.legend(loc="lower right"); ax.grid(alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / f"{safe_name}_roc_curve.png"
        plt.savefig(path, dpi=self.config.evaluation.figure_dpi, bbox_inches="tight")
        plt.close()
        return path

    def _plot_pr(
        self, y_true: np.ndarray, y_prob: np.ndarray,
        title: str, safe_name: str
    ) -> Path:
        prec, rec, _ = precision_recall_curve(y_true, y_prob)
        ap = average_precision_score(y_true, y_prob)
        fig, ax = plt.subplots(figsize=(7, 6))
        ax.plot(rec, prec, lw=2, label=f"{title} (AP = {ap:.4f})", color="#E91E63")
        baseline = float(y_true.mean())
        ax.axhline(baseline, ls="--", color="gray", label=f"Baseline ({baseline:.2f})")
        ax.set_xlabel("Recall"); ax.set_ylabel("Precision")
        ax.set_title(f"Precision-Recall Curve – {title}")
        ax.legend(); ax.grid(alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / f"{safe_name}_pr_curve.png"
        plt.savefig(path, dpi=self.config.evaluation.figure_dpi, bbox_inches="tight")
        plt.close()
        return path

    def _plot_feature_importance(
        self, fi: dict[str, float], title: str, safe_name: str, top_n: int = 20
    ) -> Path:
        ranked = sorted(fi.items(), key=lambda x: x[1], reverse=True)[:top_n]
        names  = [r[0] for r in ranked]
        scores = [r[1] for r in ranked]
        fig, ax = plt.subplots(figsize=(9, max(6, top_n * 0.4)))
        colours = ["#3F51B5" if i < 3 else "#7986CB" for i in range(len(names))]
        ax.barh(range(len(names)), scores[::-1], color=colours[::-1])
        ax.set_yticks(range(len(names)))
        ax.set_yticklabels(names[::-1], fontsize=9)
        ax.set_xlabel("Feature Importance")
        ax.set_title(f"Top {top_n} Feature Importances – {title}")
        ax.grid(axis="x", alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / f"{safe_name}_feature_importance.png"
        plt.savefig(path, dpi=self.config.evaluation.figure_dpi, bbox_inches="tight")
        plt.close()
        return path

    def _plot_comparison_bar(self, reports: list[EvaluationReport]) -> Path:
        metrics = ["accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc"]
        labels  = ["Accuracy", "Precision", "Recall", "F1", "ROC-AUC", "PR-AUC"]
        x = np.arange(len(labels))
        width = 0.8 / max(len(reports), 1)
        colours = ["#3F51B5", "#E91E63", "#FF9800", "#4CAF50", "#9C27B0", "#00BCD4"]
        fig, ax = plt.subplots(figsize=(12, 6))
        for i, r in enumerate(reports):
            vals = [getattr(r, m) for m in metrics]
            ax.bar(x + i * width - (len(reports) - 1) * width / 2,
                   vals, width=width * 0.9,
                   label=r.model_name, color=colours[i % len(colours)])
        ax.set_xticks(x); ax.set_xticklabels(labels)
        ax.set_ylim(0, 1.05); ax.set_ylabel("Score")
        ax.set_title("Model Comparison – PhishGuard")
        ax.legend(); ax.grid(axis="y", alpha=0.3)
        plt.tight_layout()
        path = self.plots_dir / "model_comparison_bar.png"
        plt.savefig(path, dpi=self.config.evaluation.figure_dpi, bbox_inches="tight")
        plt.close()
        return path
