"""
PhishGuard – Model Promotion Gate
==================================
Enforces minimum performance thresholds before a re-trained model version may
be promoted to production (active in the registry).

The gate NEVER silently promotes: if the candidate fails any threshold the
run is logged as 'blocked' and the previous active version stays in service.

Thresholds are configurable via env vars (see below) with sensible defaults
based on the Phase 2/3 validation results.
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
_GATE_LOG = _REPO_ROOT / "ml" / "outputs" / "gate_decisions.jsonl"


def _threshold(name: str, default: float) -> float:
    return float(os.getenv(f"PHISHGUARD_GATE_{name}", default))


# Threshold dict keys are METRIC names (f1, roc_auc, …) — the env vars keep
# the descriptive MIN_* names, e.g. PHISHGUARD_GATE_MIN_F1=0.95.
DEFAULT_THRESHOLDS = {
    "f1": _threshold("MIN_F1", 0.95),
    "roc_auc": _threshold("MIN_ROC_AUC", 0.98),
    "recall": _threshold("MIN_RECALL", 0.93),
    "pr_auc": _threshold("MIN_PR_AUC", 0.90),
}


def evaluate_gate(
    metrics: dict[str, float],
    thresholds: dict[str, float] | None = None,
) -> tuple[bool, list[str]]:
    """
    Check candidate metrics against the promotion thresholds.

    Returns:
        (passed, reasons) where reasons lists each failed check, e.g.
        ["f1 0.930 < 0.950"].
    """
    thr = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    failures: list[str] = []
    for metric, minimum in thr.items():
        value = metrics.get(metric)
        if value is None:
            failures.append(f"{metric}: missing")
        elif float(value) < minimum:
            failures.append(f"{metric}: {value:.4f} < {minimum:.4f}")
    return (not failures), failures


def record_decision(
    model_type: str,
    candidate_version: str,
    metrics: dict[str, float],
    passed: bool,
    failures: list[str],
) -> None:
    """Append the gate decision to the JSONL decision log."""
    try:
        _GATE_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(_GATE_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "model_type": model_type,
                "candidate_version": candidate_version,
                "metrics": metrics,
                "passed": passed,
                "failures": failures,
                "decided_at": datetime.now(timezone.utc).isoformat(),
            }) + "\n")
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Could not write gate decision log: %s", exc)


def promote_if_gate_passed(
    registry: Any,
    model_type: str,
    candidate_version: str,
    metrics: dict[str, float],
    thresholds: dict[str, float] | None = None,
) -> dict[str, Any]:
    """
    Promote *candidate_version* to active only if it passes the gate.

    Args:
        registry:           ml.registry.model_registry.ModelRegistry instance.
        model_type:         'rf' | 'xgb' | 'dnn' | 'ensemble'.
        candidate_version:  Version string of the candidate in the registry.
        metrics:            Evaluation metrics of the candidate.
        thresholds:         Optional override thresholds.

    Returns:
        Decision dict: {model_type, candidate_version, passed, promoted, reasons}
    """
    passed, failures = evaluate_gate(metrics, thresholds)
    promoted = False
    if passed:
        try:
            registry.set_active(model_type, candidate_version)
            promoted = True
            logger.info("Gate PASSED → promoted %s v%s", model_type, candidate_version)
        except Exception as exc:
            failures.append(f"promotion failed: {exc}")
            passed = False

    record_decision(model_type, candidate_version, metrics, passed and promoted, failures)
    return {
        "model_type": model_type,
        "candidate_version": candidate_version,
        "passed": passed,
        "promoted": promoted,
        "failures": failures,
    }
