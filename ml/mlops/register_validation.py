"""
PhishGuard – Register Validation Results
==========================================
Fills the Phase 3 audit gap: DNN and the stacking ensemble were trained but
never registered in ``models/registry.json``, and registry metadata was empty.

This utility:
  1. Registers the DNN artifact (v1.0.0) and the stacking ensemble (v1.0.0)
     if they are not already present.
  2. Persists the metrics from ``ml/outputs/reports/validation_report.json``
     as registry metadata (accuracy, f1, roc_auc, …, dataset_version).

Run after a validation run:
    python -m ml.mlops.register_validation
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ml.registry.model_registry import ModelRegistry  # noqa: E402

ARTIFACTS = {
    "dnn": "models/dnn/dnn_best.keras",
    "ensemble": "models/ensemble/meta_learner.joblib",
}


def main() -> None:
    registry = ModelRegistry(str(_REPO_ROOT / "models"))
    report_path = _REPO_ROOT / "ml" / "outputs" / "reports" / "validation_report.json"
    if not report_path.exists():
        logger.error("No validation report found at %s — run the harness first.", report_path)
        raise SystemExit(1)

    report = json.loads(report_path.read_text(encoding="utf-8"))
    metrics_by_model: dict[str, dict] = report.get("models", {})

    # 1. Register missing artifacts (DNN + ensemble were trained but unregistered)
    for model_type, rel_path in ARTIFACTS.items():
        if registry.get_active_version(model_type) is not None:
            continue
        path = _REPO_ROOT / rel_path
        if not path.exists():
            logger.warning("%s artifact missing at %s — skipping", model_type, path)
            continue
        if model_type == "dnn":
            import tensorflow as tf
            model = tf.keras.models.load_model(str(path))
        else:
            import joblib
            model = joblib.load(path)
        registry.save_model(model, model_type, "1.0.0", {})
        logger.info("Registered %s v1.0.0", model_type)

    # 2. Attach validation metrics as metadata for every model type
    for model_type, metrics in metrics_by_model.items():
        if registry.get_active_version(model_type) is None:
            continue
        version = registry.get_active_version(model_type)
        clean = {
            k: v for k, v in metrics.items()
            if isinstance(v, (int, float, str)) and k not in (
                "feature_importance", "classification_report_dict", "confusion_matrix",
                "notes", "model_name", "model_version",
            )
        }
        clean["dataset_version"] = report.get("dataset_version", "")
        clean["validation_report"] = str(report_path)
        try:
            entry = registry._get_entry(model_type, version)
            registry._update_manifest(
                model_type, version, entry["file_path"], clean,
            )
            logger.info("Metadata updated for %s v%s", model_type, version)
        except Exception as exc:
            logger.warning("Metadata update failed for %s: %s", model_type, exc)

    registry.print_summary()


if __name__ == "__main__":
    main()
