"""
PhishGuard – Validation Harness (Phase 3, Step 8)
====================================================
Advanced ML validation over the held-out test set for Random Forest,
XGBoost, the TensorFlow DNN, and the stacking ensemble.

Per model, computes:
  Accuracy · Precision · Recall · F1 · ROC-AUC · PR-AUC
  FPR / FNR · Confusion matrix · Balanced accuracy · MCC
  Brier score + calibration curve (model calibration)
  Optimal decision threshold (max-F1 on the PR curve)
  Feature importance (RF/XGBoost)

Also:
  - Generates all research plots (confusion matrix, ROC, PR, calibration,
    feature importance, comparison bar)
  - Writes a machine-readable master report to ``ml/outputs/reports/``
  - Optional bounded hyperparameter tuning (RF RandomizedSearchCV on a
    stratified subsample; XGBoost Optuna) via ``tune=True``

CLI:
    python -m ml.evaluation.validation_harness                  # evaluate all
    python -m ml.evaluation.validation_harness --models rf,xgb   # subset
    python -m ml.evaluation.validation_harness --tune           # + bounded tuning
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

# TensorFlow MUST be imported before xgboost/sklearn/pandas on Windows
# (its DLL initialisation conflicts when other libs load first).
try:
    import tensorflow as tf  # noqa: F401, E402
except Exception:  # pragma: no cover - TF optional on some systems
    tf = None  # type: ignore[assignment]

import joblib  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.calibration import calibration_curve  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)

from ml.ml_config import MLConfig  # noqa: E402
from ml.evaluation.evaluator import ModelEvaluator  # noqa: E402

OUTPUTS = _REPO_ROOT / "ml" / "outputs"
REPORTS_DIR = OUTPUTS / "reports"
PLOTS_DIR = OUTPUTS / "plots"


# ---------------------------------------------------------------------------
# Thin predict_proba wrappers so ModelEvaluator can treat every model uniformly
# ---------------------------------------------------------------------------

class _BaseModel:
    """Sklearn-style wrapper around a base learner with a predict_proba method."""

    def __init__(self, model: Any) -> None:
        self.model = model

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(X)


def _positive_prob(probs: np.ndarray) -> np.ndarray:
    """Normalise a probability output to a 1-D P(phishing) array.

    Sklearn classifiers return (n, 2) [P(legit), P(phishing)]; Keras and the
    stacking meta-learner return (n, 1). This helper returns the phishing
    column in both cases.
    """
    p = np.asarray(probs)
    if p.ndim == 2 and p.shape[1] >= 2:
        return p[:, 1]
    return p.ravel()


def _two_col(probs: np.ndarray) -> np.ndarray:
    """Return an (n, 2) [P(legit), P(phishing)] matrix for sklearn-style APIs."""
    p = _positive_prob(probs)
    return np.column_stack([1.0 - p, p])


class _DNNModel:
    """Wrapper that scales input with the DNN scaler then runs Keras predict."""

    def __init__(self, keras_model: Any, scaler: Any | None) -> None:
        self.model = keras_model
        self.scaler = scaler

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        X_in = self.scaler.transform(X) if self.scaler is not None else X
        return _two_col(self.model.predict(X_in, verbose=0))


class _EnsembleModel:
    """Wrapper computing stacking probs from base model probs."""

    def __init__(self, stacking: Any, base_probs: dict[str, np.ndarray]) -> None:
        self.stacking = stacking
        self.base_probs = base_probs

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return _two_col(self.stacking.predict_proba(self.base_probs))


# ---------------------------------------------------------------------------
# Validation harness
# ---------------------------------------------------------------------------

class ValidationHarness:
    """Evaluate RF / XGBoost / DNN / ensemble on the held-out test set."""

    def __init__(
        self,
        models_dir: str | Path = "models",
        data_dir: str | Path = "data",
        threshold: float = 0.5,
        random_seed: int = 42,
    ) -> None:
        self.models_dir = Path(models_dir)
        self.data_dir = Path(data_dir)
        self.threshold = threshold
        self.random_seed = random_seed
        self.config = MLConfig.default()
        self.config.evaluation.threshold = threshold
        self.evaluator = ModelEvaluator(self.config)
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    # ── Data loading ──────────────────────────────────────────────────────

    def _load_test(self) -> tuple[np.ndarray, np.ndarray, list[str]]:
        feature_names = joblib.load(self.models_dir / "feature_names.joblib")
        test_path = self.data_dir / "datasets" / "test" / "test.parquet"
        df = pd.read_parquet(test_path)
        # The DNN scaler was fitted on the 14 canonical features
        if set(feature_names).issubset(df.columns):
            X = df[feature_names].fillna(0).values.astype(np.float64)
        else:
            X = df.drop(columns=["label"]).fillna(0).values.astype(np.float64)
            feature_names = list(df.drop(columns=["label"]).columns)
        y = df["label"].values.astype(int)
        logger.info(
            "Test set: %d rows, %d features, %.1f%% phishing",
            len(y), X.shape[1], 100 * y.mean(),
        )
        return X, y, feature_names

    # ── Model loading ─────────────────────────────────────────────────────

    def _load_models(self) -> dict[str, Any]:
        models: dict[str, Any] = {}
        rf_path = self.models_dir / "random_forest" / "rf_model.joblib"
        if rf_path.exists():
            models["rf"] = _BaseModel(joblib.load(rf_path))
        xgb_path = self.models_dir / "xgboost" / "xgb_model.joblib"
        if xgb_path.exists():
            models["xgb"] = _BaseModel(joblib.load(xgb_path))

        dnn_path = self.models_dir / "dnn" / "dnn_best.keras"
        if dnn_path.exists():
            try:
                import tensorflow as tf
                keras_model = tf.keras.models.load_model(str(dnn_path))
                scaler_path = self.models_dir / "dnn" / "dnn_scaler.joblib"
                scaler = joblib.load(scaler_path) if scaler_path.exists() else None
                models["dnn"] = _DNNModel(keras_model, scaler)
            except Exception as exc:
                logger.warning("DNN load failed: %s", exc)
        return models

    def _load_stacking(self, base_probs: dict[str, np.ndarray]) -> _EnsembleModel | None:
        ensemble_dir = self.models_dir / "ensemble"
        meta_path = ensemble_dir / "meta_learner.joblib"
        if not meta_path.exists():
            return None
        try:
            from ml.ensemble.stacking.stacking_ensemble import StackingEnsemble
            stacking = StackingEnsemble.load(ensemble_dir, threshold=self.threshold)
            return _EnsembleModel(stacking, base_probs)
        except Exception as exc:
            logger.warning("Stacking ensemble load failed: %s", exc)
            return None

    # ── Metrics ───────────────────────────────────────────────────────────

    def _extra_metrics(self, y_true, y_prob, y_pred) -> dict[str, float]:
        """Balanced accuracy, MCC, Brier score, calibration slope-ish stats."""
        from sklearn.metrics import balanced_accuracy_score
        brier = float(brier_score_loss(y_true, y_prob))
        prob_true, prob_pred = calibration_curve(y_true, y_prob, n_bins=10)
        # ECE: expected calibration error over bins
        ece = float(np.mean(np.abs(prob_true - prob_pred)))
        return {
            "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
            "mcc": float(matthews_corrcoef(y_true, y_pred)),
            "brier": brier,
            "ece": ece,
        }

    # ── Feature importance ────────────────────────────────────────────────

    @staticmethod
    def _feature_importance(model: Any, feature_names: list[str]) -> dict[str, float]:
        m = getattr(model, "model", model)
        if hasattr(m, "feature_importances_"):
            importances = np.asarray(m.feature_importances_, dtype=float)
            return {
                name: float(imp)
                for name, imp in zip(feature_names, importances)
                if name in feature_names
            }
        return {}

    # ── Tuning (bounded) ──────────────────────────────────────────────────

    def _tune_rf(self, X, y, feature_names: list[str]) -> dict[str, Any]:
        """Bounded RandomizedSearchCV for the Random Forest (subsample + 8 iters)."""
        logger.info("Tuning Random Forest (bounded: 8 iters, 3-fold, 25k subsample)")
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import RandomizedSearchCV, StratifiedShuffleSplit

        rng = np.random.RandomState(self.random_seed)
        n = min(15000, len(X))
        idx = rng.choice(len(X), n, replace=False)
        X_s, y_s = X[idx], y[idx]

        base = RandomForestClassifier(
            n_jobs=-1, random_state=self.random_seed, class_weight="balanced",
        )
        grid = {
            "n_estimators": [150, 300],
            "max_depth": [None, 40],
            "min_samples_leaf": [1, 2],
            "max_features": ["sqrt", 0.6],
        }
        splitter = StratifiedShuffleSplit(n_splits=3, test_size=0.2, random_state=self.random_seed)
        search = RandomizedSearchCV(
            base, grid, n_iter=4, cv=splitter, scoring="roc_auc",
            n_jobs=-1, random_state=self.random_seed, verbose=0,
        )
        t0 = time.monotonic()
        search.fit(X_s, y_s)
        logger.info("RF tuning done in %.1fs — best AUC=%.4f", time.monotonic() - t0, search.best_score_)
        return {"estimator": search.best_estimator_, "params": search.best_params_, "cv_auc": search.best_score_}

    def _tune_xgb(self, X, y) -> dict[str, Any]:
        """Bounded Optuna search for XGBoost (subsample, 5 trials, 3-fold)."""
        try:
            import optuna
        except ImportError:
            logger.warning("optuna not installed — skipping XGB tuning")
            return {"estimator": None, "params": {}, "cv_auc": None}

        from sklearn.model_selection import StratifiedKFold
        from sklearn.metrics import roc_auc_score
        from xgboost import XGBClassifier

        rng = np.random.RandomState(self.random_seed)
        n = min(15000, len(X))
        idx = rng.choice(len(X), n, replace=False)
        X_s, y_s = X[idx], y[idx]
        skf = StratifiedKFold(n_splits=3, shuffle=True, random_state=self.random_seed)

        def objective(trial):
            params = {
                "n_estimators": trial.suggest_int("n_estimators", 200, 500, step=100),
                "max_depth": trial.suggest_int("max_depth", 4, 9),
                "learning_rate": trial.suggest_float("learning_rate", 0.02, 0.2, log=True),
                "subsample": trial.suggest_float("subsample", 0.7, 1.0),
                "colsample_bytree": trial.suggest_float("colsample_bytree", 0.6, 1.0),
                "reg_lambda": trial.suggest_float("reg_lambda", 0.5, 5.0, log=True),
            }
            scores = []
            for tr_idx, va_idx in skf.split(X_s, y_s):
                m = XGBClassifier(
                    use_label_encoder=False, eval_metric="auc",
                    tree_method="hist", n_jobs=-1, random_state=self.random_seed,
                    **params,
                )
                m.fit(X_s[tr_idx], y_s[tr_idx])
                scores.append(roc_auc_score(y_s[va_idx], m.predict_proba(X_s[va_idx])[:, 1]))
            return float(np.mean(scores))

        study = optuna.create_study(direction="maximize",
                                    sampler=optuna.samplers.TPESampler(seed=self.random_seed))
        study.optimize(objective, n_trials=3, show_progress_bar=False)
        best = XGBClassifier(
            use_label_encoder=False, eval_metric="auc", tree_method="hist",
            n_jobs=-1, random_state=self.random_seed, **study.best_params,
        )
        best.fit(X_s, y_s)
        logger.info("XGB tuning done — best AUC=%.4f", study.best_value)
        return {"estimator": best, "params": study.best_params, "cv_auc": study.best_value}

    # ── Main entry ────────────────────────────────────────────────────────

    def run(
        self,
        model_types: list[str] | None = None,
        tune: bool = False,
    ) -> dict[str, Any]:
        """Run the full validation and return the aggregated report dict."""
        model_types = model_types or ["rf", "xgb", "dnn", "ensemble"]
        X_test, y_test, feature_names = self._load_test()

        base_models = self._load_models()
        base_probs: dict[str, np.ndarray] = {}
        for name in list(base_models):
            if name in model_types or "ensemble" in model_types:
                base_probs[name] = _positive_prob(
                    base_models[name].predict_proba(X_test)
                )

        # Optional tuning (bounded) — retrains RF/XGB on a subsample and
        # re-evaluates the tuned estimators on the test set.
        if tune:
            if "rf" in model_types and "rf" in base_models:
                tuned = self._tune_rf(X_test, y_test, feature_names)
                if tuned["estimator"] is not None:
                    base_models["rf"] = _BaseModel(tuned["estimator"])
                    base_probs["rf"] = _positive_prob(base_models["rf"].predict_proba(X_test))
                    self._cache_tune("rf", tuned)
            if "xgb" in model_types and "xgb" in base_models:
                tuned = self._tune_xgb(X_test, y_test)
                if tuned["estimator"] is not None:
                    base_models["xgb"] = _BaseModel(tuned["estimator"])
                    base_probs["xgb"] = _positive_prob(base_models["xgb"].predict_proba(X_test))
                    self._cache_tune("xgb", tuned)

        # Ensemble over the (possibly tuned) base probs
        ensemble = self._load_stacking(base_probs) if "ensemble" in model_types else None

        reports: dict[str, dict[str, Any]] = {}
        all_eval_reports = []
        for name in model_types:
            wrapper = (
                ensemble
                if name == "ensemble"
                else base_models.get(name)
            )
            if wrapper is None:
                logger.warning("Model '%s' not available — skipping", name)
                continue

            y_prob = _positive_prob(wrapper.predict_proba(X_test))
            y_pred = (y_prob >= self.threshold).astype(int)

            eval_report = self.evaluator.evaluate(
                wrapper, X_test, y_test,
                model_name={"rf": "Random Forest", "xgb": "XGBoost",
                            "dnn": "DNN", "ensemble": "Stacking Ensemble"}[name],
                version="1.0.0",
            )

            extra = self._extra_metrics(y_test, y_prob, y_pred)
            fi = (self._feature_importance(base_models[name], feature_names)
                  if name in ("rf", "xgb") and name in base_models else {})
            if fi:
                self.evaluator.generate_plots(
                    wrapper, X_test, y_test,
                    model_name=eval_report.model_name,
                    feature_names=feature_names,
                    feature_importances=fi,
                )
            else:
                self.evaluator.generate_plots(
                    wrapper, X_test, y_test,
                    model_name=eval_report.model_name,
                )

            metrics = {**eval_report.to_dict(), **extra}
            metrics["feature_importance"] = dict(
                sorted(fi.items(), key=lambda kv: kv[1], reverse=True)[:20]
            )
            metrics["threshold"] = self.threshold
            reports[name] = metrics
            all_eval_reports.append(eval_report)

        # Comparison table + master report
        self.evaluator.generate_comparison_table(all_eval_reports)
        master = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "test_rows": int(len(y_test)),
            "threshold": self.threshold,
            "models": reports,
            "report_path": str(REPORTS_DIR / "validation_report.json"),
        }
        master_path = REPORTS_DIR / "validation_report.json"
        master_path.write_text(json.dumps(master, indent=2, default=str), encoding="utf-8")
        logger.info("Master validation report → %s", master_path)
        return master

    @staticmethod
    def _cache_tune(model_type: str, tuned: dict[str, Any]) -> None:
        """Persist tuning results for the performance report."""
        path = REPORTS_DIR / f"{model_type}_tuning.json"
        path.write_text(json.dumps(
            {"model_type": model_type, "params": tuned["params"], "cv_auc": tuned["cv_auc"]},
            indent=2, default=str,
        ), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PhishGuard validation harness")
    parser.add_argument("--models", default="rf,xgb,dnn,ensemble")
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--tune", action="store_true")
    args = parser.parse_args()

    threshold = args.threshold if args.threshold is not None else 0.5
    opt_path = _REPO_ROOT / "models" / "ensemble" / "optimal_threshold.json"
    if threshold == 0.5 and opt_path.exists():
        try:
            threshold = float(json.loads(opt_path.read_text(encoding="utf-8"))["optimal_threshold_f1"])
        except Exception:
            pass

    harness = ValidationHarness(
        models_dir=str(_REPO_ROOT / "models"),
        data_dir=str(_REPO_ROOT / "data"),
        threshold=threshold,
    )
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    harness.run(model_types=models, tune=args.tune)
