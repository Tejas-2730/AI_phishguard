"""
PhishGuard – Experiment Tracker
================================
MLflow-backed experiment tracking with a structured-JSON fallback so the
pipeline works even when MLflow is unavailable (offline training runs).

Tracks (per run):
  - dataset version (data_version)
  - feature version / feature count
  - model hyperparameters (params)
  - evaluation metrics (metrics)
  - artifact paths (models, plots, reports)
  - git commit + timestamp

Environment:
  PHISHGUARD_MLFLOW_TRACKING_URI   MLflow tracking URI (default: ./mlruns)
  PHISHGUARD_MLFLOW_EXPERIMENT     Experiment name (default: phishguard)

Usage:
    with ExperimentTracker("rf_hyperopt") as run:
        run.log_params({"n_estimators": 300})
        run.log_metrics({"f1": 0.988, "roc_auc": 0.997})
        run.log_artifact("models/random_forest/rf_model_v1.1.0.joblib")
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[2]
# MLflow 3.x deprecated the filesystem backend — use a local SQLite store.
_DEFAULT_URI = "sqlite:///" + (_REPO_ROOT / "mlflow.db").as_posix()
_FALLBACK_DIR = _REPO_ROOT / "ml" / "logs" / "experiments"


def _import_mlflow():
    try:
        import mlflow  # noqa: PLC0415
        return mlflow
    except ImportError:
        return None


class ExperimentTracker:
    """
    Context manager that logs params, metrics, and artifacts for one run.

    Backed by MLflow when installed; otherwise writes a JSON run record to
    ``ml/logs/experiments/`` (same schema as the MLflow run row).
    """

    def __init__(
        self,
        experiment_name: str = "phishguard",
        run_name: str | None = None,
        tags: dict[str, str] | None = None,
    ) -> None:
        self.experiment_name = experiment_name
        self.run_name = run_name
        self.tags = dict(tags or {})
        self.mlflow = _import_mlflow()
        self.tracking_uri = os.getenv(
            "PHISHGUARD_MLFLOW_TRACKING_URI", _DEFAULT_URI
        )
        self.run_id: str | None = None
        self._record: dict[str, Any] = {"experiment": experiment_name}

    # ── Context manager ──────────────────────────────────────────────────

    def __enter__(self) -> "ExperimentTracker":
        self._record["started_at"] = datetime.now(timezone.utc).isoformat()
        self._record["tags"] = self.tags
        if self.mlflow is not None:
            try:
                self.mlflow.set_tracking_uri(self.tracking_uri)
                self.mlflow.set_experiment(self.experiment_name)
                run = self.mlflow.start_run(run_name=self.run_name)
                self.run_id = run.info.run_id
                for key, value in self.tags.items():
                    self.mlflow.set_tag(key, value)
                self.mlflow.set_tag("phishguard.dataset_version", self.tags.get("dataset_version", ""))
                logger.info(
                    "MLflow run started: experiment=%s run=%s",
                    self.experiment_name, self.run_id,
                )
            except Exception as exc:
                logger.warning("MLflow start failed — using JSON fallback: %s", exc)
                self.mlflow = None
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._record["ended_at"] = datetime.now(timezone.utc).isoformat()
        self._record["status"] = "failed" if exc_type else "completed"
        self._write_fallback()
        if self.mlflow is not None:
            try:
                self.mlflow.end_run(status="FAILED" if exc_type else "FINISHED")
            except Exception:
                pass

    # ── Logging ──────────────────────────────────────────────────────────

    def log_params(self, params: dict[str, Any]) -> None:
        self._record["params"] = {**self._record.get("params", {}), **params}
        if self.mlflow is not None:
            try:
                self.mlflow.log_params({k: str(v) for k, v in params.items()})
            except Exception as exc:
                logger.debug("MLflow log_params failed: %s", exc)

    def log_metrics(self, metrics: dict[str, float]) -> None:
        self._record["metrics"] = {**self._record.get("metrics", {}), **metrics}
        if self.mlflow is not None:
            try:
                self.mlflow.log_metrics(metrics)
            except Exception as exc:
                logger.debug("MLflow log_metrics failed: %s", exc)

    def log_artifact(self, path: str | Path) -> None:
        artifact = str(path)
        artifacts = self._record.setdefault("artifacts", [])
        if artifact not in artifacts:
            artifacts.append(artifact)
        if self.mlflow is not None:
            try:
                self.mlflow.log_artifact(artifact)
            except Exception as exc:
                logger.debug("MLflow log_artifact failed: %s", exc)

    def set_tag(self, key: str, value: str) -> None:
        self.tags[key] = value
        if self.mlflow is not None:
            try:
                self.mlflow.set_tag(key, value)
            except Exception:
                pass

    # ── Fallback persistence ─────────────────────────────────────────────

    def _write_fallback(self) -> None:
        if self.mlflow is not None:
            return
        try:
            _FALLBACK_DIR.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in self.experiment_name)
            path = _FALLBACK_DIR / f"{safe}_{stamp}.json"
            path.write_text(json.dumps(self._record, indent=2, default=str), encoding="utf-8")
            logger.info("Experiment record (fallback) written → %s", path)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not write fallback experiment record: %s", exc)
