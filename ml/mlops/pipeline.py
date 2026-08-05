"""
PhishGuard – MLOps Pipeline Orchestrator
==========================================
Ties the ML lifecycle together:

    1. Dataset versioning      → record_dataset_version()
    2. Experiment tracking     → ExperimentTracker (MLflow / JSON fallback)
    3. Evaluation              → validation harness metrics (Step 8)
    4. Registry versioning     → ModelRegistry.save_model() + metadata
    5. Promotion gate          → promote_if_gate_passed()
    6. Model version bump      → semver PATCH on reruns

CLI:
    python -m ml.mlops.pipeline evaluate --models rf,xgb,dnn,ensemble
    python -m ml.mlops.pipeline train-and-register --tune
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


def _registry() -> Any:
    from ml.registry.model_registry import ModelRegistry
    return ModelRegistry(str(_REPO_ROOT / "models"))


def evaluate_models(
    model_types: list[str] | None = None,
    threshold: float = 0.5,
    tune: bool = False,
) -> dict:
    """
    Run the validation harness over the requested models and register the
    resulting metrics in the model registry + an MLflow experiment.

    Returns {model_type: metrics_dict}.
    """
    from ml.mlops.data_version import get_latest_dataset_version, record_dataset_version
    from ml.mlops.experiment_tracker import ExperimentTracker

    dataset_version = record_dataset_version()
    model_types = model_types or ["rf", "xgb", "dnn", "ensemble"]

    # Imported lazily so the pipeline works even if the harness deps changed
    from ml.evaluation.validation_harness import ValidationHarness

    harness = ValidationHarness(
        models_dir=str(_REPO_ROOT / "models"),
        data_dir=str(_REPO_ROOT / "data"),
        threshold=threshold,
    )
    report = harness.run(model_types=model_types, tune=tune)

    registry = _registry()
    all_metrics: dict = {}
    with ExperimentTracker(
        experiment_name="phishguard_validation",
        tags={
            "dataset_version": dataset_version,
            "models": ",".join(model_types),
            "tuned": str(tune),
        },
    ) as run:
        for model_type, metrics in report.get("models", {}).items():
            all_metrics[model_type] = metrics
            run.log_metrics({f"{model_type}.{k}": v for k, v in metrics.items()})
            run.log_params({f"{model_type}.params": str(metrics.get("params", {}))})
        run.set_tag("dataset_version", dataset_version)
        run.log_artifact(report.get("report_path", ""))

    # Persist metrics into the registry manifest (metadata per version)
    for model_type, metrics in all_metrics.items():
        version = registry.get_active_version(model_type)
        if version is None:
            version = "1.0.0"
        try:
            registry._update_manifest(
                model_type, version,
                registry._get_entry(model_type, version)["file_path"],
                {k: v for k, v in metrics.items() if isinstance(v, (int, float, str))},
            )
        except Exception as exc:
            logger.warning("Could not update registry metadata for %s: %s", model_type, exc)

    logger.info("Evaluation complete: %s", ", ".join(all_metrics))
    return all_metrics


def train_and_register(
    model_types: list[str] | None = None,
    tune: bool = False,
    promote: bool = True,
) -> dict:
    """
    End-to-end: evaluate current models → (optionally) tune → save candidate
    versions to the registry → run the promotion gate → activate winners.

    This is the function a CI/CD MLOps job calls after retraining.
    """
    from ml.mlops.data_version import record_dataset_version
    from ml.mlops.experiment_tracker import ExperimentTracker
    from ml.mlops.model_gate import promote_if_gate_passed

    dataset_version = record_dataset_version()
    registry = _registry()
    model_types = model_types or ["rf", "xgb", "dnn", "ensemble"]
    results: dict = {"dataset_version": dataset_version, "decisions": {}}

    from ml.evaluation.validation_harness import ValidationHarness
    harness = ValidationHarness(
        models_dir=str(_REPO_ROOT / "models"),
        data_dir=str(_REPO_ROOT / "data"),
    )
    report = harness.run(model_types=model_types, tune=tune)

    with ExperimentTracker(
        experiment_name="phishguard_train_register",
        tags={"dataset_version": dataset_version, "promote": str(promote)},
    ) as run:
        for model_type, metrics in report.get("models", {}).items():
            run.log_metrics({f"{model_type}.{k}": v for k, v in metrics.items()})

            # Version bump: PATCH each rerun unless a version was passed in
            active = registry.get_active_version(model_type) or "1.0.0"
            major, minor, patch = (int(x) for x in active.split(".")[:3])
            candidate_version = f"{major}.{minor}.{patch + 1}"

            # Save the candidate artifacts under the new version
            if model_type in ("rf", "xgb") and report.get("artifacts", {}).get(model_type):
                model = report["artifacts"][model_type]["model"]
                registry.save_model(model, model_type, candidate_version, {
                    **metrics, "dataset_version": dataset_version,
                })
            else:
                # DNN/ensemble artifacts are saved by the training harness;
                # here we just record metadata for the version entry.
                try:
                    registry._update_manifest(model_type, candidate_version, (
                        registry._model_dir(model_type)
                        / {"dnn": "dnn_best.keras", "ensemble": "meta_learner.joblib"}.get(
                            model_type, f"{model_type}_model.joblib")
                    ).as_posix(), {**metrics, "dataset_version": dataset_version})
                except Exception as exc:
                    logger.warning("Manifest update for %s skipped: %s", model_type, exc)

            # Gate + promotion
            if promote:
                decision = promote_if_gate_passed(
                    registry, model_type, candidate_version, metrics
                )
                results["decisions"][model_type] = decision
            run.log_params({f"{model_type}.candidate_version": candidate_version})

    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PhishGuard MLOps pipeline")
    sub = parser.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("evaluate", help="Evaluate current models")
    ev.add_argument("--models", default="rf,xgb,dnn,ensemble")
    ev.add_argument("--threshold", type=float, default=0.5)
    ev.add_argument("--tune", action="store_true")

    tr = sub.add_parser("train-and-register", help="Evaluate + register + gate")
    tr.add_argument("--models", default="rf,xgb,dnn,ensemble")
    tr.add_argument("--tune", action="store_true")
    tr.add_argument("--no-promote", action="store_true")

    args = parser.parse_args()
    models = [m.strip() for m in args.models.split(",") if m.strip()]

    if args.command == "evaluate":
        evaluate_models(models, threshold=args.threshold, tune=args.tune)
    else:
        train_and_register(models, tune=args.tune, promote=not args.no_promote)
