"""
PhishGuard – Data Validator
=============================
Two-layer validation:
  1. Row-level   – Pydantic URLRecord model validates each row
  2. Dataset-level – statistical assertions on the full DataFrame
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pandas as pd
from pydantic import BaseModel, field_validator

from src.utils.config import ValidationConfig, get_logger

logger = get_logger(__name__)


# ── Pydantic row schema ───────────────────────────────────────────────────────

class URLRecord(BaseModel):
    url: str
    label: int
    source: str | None = None
    rank: float | None = None

    @field_validator("url")
    @classmethod
    def valid_scheme(cls, v: str) -> str:
        parsed = urlparse(v)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Invalid scheme: {parsed.scheme!r}")
        if not parsed.netloc:
            raise ValueError("No hostname")
        return v

    @field_validator("label")
    @classmethod
    def binary_label(cls, v: int) -> int:
        if v not in (0, 1):
            raise ValueError(f"label must be 0 or 1, got {v}")
        return v

    @field_validator("rank", mode="before")
    @classmethod
    def clean_rank(cls, v):
        if pd.isna(v):
            return None
        return v


# ── Report ────────────────────────────────────────────────────────────────────

@dataclass
class ValidationReport:
    total_rows:     int = 0
    valid_rows:     int = 0
    invalid_rows:   int = 0
    errors:         list[dict[str, Any]] = field(default_factory=list)
    dataset_checks: dict[str, Any]       = field(default_factory=dict)

    @property
    def is_valid(self) -> bool:
        return all(v is True for v in self.dataset_checks.values() if isinstance(v, bool))

    def save(self, output_dir: str) -> None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        path = out / "validation_report.json"
        data = {
            "total_rows":     self.total_rows,
            "valid_rows":     self.valid_rows,
            "invalid_rows":   self.invalid_rows,
            "error_sample":   self.errors[:20],
            "dataset_checks": {k: (v if not isinstance(v, dict) else v)
                                for k, v in self.dataset_checks.items()},
            "is_valid":       self.is_valid,
        }
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        logger.info("Validation report → %s", path)

    def log(self) -> None:
        logger.info("=== Validation Report ===")
        logger.info("  Total    : %d", self.total_rows)
        logger.info("  Valid    : %d", self.valid_rows)
        logger.info("  Invalid  : %d (%.1f%%)",
                    self.invalid_rows,
                    100 * self.invalid_rows / max(self.total_rows, 1))
        for k, v in self.dataset_checks.items():
            sym = "✓" if v is True else ("✗" if v is False else "i")
            logger.info("  [%s] %s: %s", sym, k, v)


# ── Validator ─────────────────────────────────────────────────────────────────

class DataValidator:
    """
    Validates cleaned dataset.

    Usage:
        validator = DataValidator(config.validation)
        valid_df, report = validator.validate(clean_df)
    """

    def __init__(self, config: ValidationConfig) -> None:
        self.config = config

    def validate(self, df: pd.DataFrame) -> tuple[pd.DataFrame, ValidationReport]:
        report = ValidationReport(total_rows=len(df))
        df, report = self._validate_rows(df, report)
        report = self._check_required_columns(df, report)
        report = self._check_label_distribution(df, report)
        report = self._check_missing_values(df, report)
        report = self._check_minimum_size(df, report)
        report.valid_rows   = len(df)
        report.invalid_rows = report.total_rows - report.valid_rows
        report.log()
        return df, report

    # ── private ───────────────────────────────────────────────────────────

    def _validate_rows(
        self, df: pd.DataFrame, report: ValidationReport
    ) -> tuple[pd.DataFrame, ValidationReport]:
        valid_idx: list[int] = []
        for idx, row in df.iterrows():
            try:
                URLRecord(**{k: v for k, v in row.items() if k in URLRecord.model_fields})
                valid_idx.append(idx)   # type: ignore[arg-type]
            except Exception as exc:
                report.errors.append({"row": idx, "url": row.get("url", "?")[:80], "error": str(exc)})
        if report.errors:
            logger.warning("%d rows failed row-level validation", len(report.errors))
        return df.loc[valid_idx].reset_index(drop=True), report

    def _check_required_columns(self, df: pd.DataFrame, report: ValidationReport) -> ValidationReport:
        for col in self.config.required_columns:
            report.dataset_checks[f"column_{col}_present"] = col in df.columns
        return report

    def _check_label_distribution(self, df: pd.DataFrame, report: ValidationReport) -> ValidationReport:
        if "label" not in df.columns:
            return report
        counts = df["label"].value_counts()
        p, l = int(counts.get(1, 0)), int(counts.get(0, 0))
        total = p + l
        report.dataset_checks["has_phishing_samples"]   = p > 0
        report.dataset_checks["has_legitimate_samples"] = l > 0
        report.dataset_checks["label_distribution"]     = {"phishing": p, "legitimate": l}
        report.dataset_checks["phishing_ratio"]         = round(p / max(total, 1), 4)
        logger.info("Label distribution – phishing: %d, legitimate: %d (ratio: %.3f)", p, l, p / max(total, 1))
        return report

    def _check_missing_values(self, df: pd.DataFrame, report: ValidationReport) -> ValidationReport:
        if len(df) == 0:
            return report
        max_miss = float(df.isnull().mean().max())
        key = f"max_missing_ratio_lte_{self.config.max_missing_ratio}"
        report.dataset_checks[key] = max_miss <= self.config.max_missing_ratio
        logger.info("Max column missing ratio: %.3f (threshold %.2f)", max_miss, self.config.max_missing_ratio)
        return report

    def _check_minimum_size(self, df: pd.DataFrame, report: ValidationReport) -> ValidationReport:
        report.dataset_checks["minimum_500_samples"] = len(df) >= 500
        return report
