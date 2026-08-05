"""
PhishGuard – Pipeline Configuration Loader
============================================
Loads configs/pipeline_config.yaml and exposes a validated PipelineConfig
object via get_config() (LRU-cached after first call).

Override any setting with PHISHGUARD__<SECTION>__<KEY>=value.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Sub-config models
# ---------------------------------------------------------------------------

class DataSourceConfig(BaseModel):
    url: str
    format: str
    label: int
    max_records: int = 50_000
    timeout_seconds: int = 60
    retry_attempts: int = 3
    retry_backoff_seconds: int = 5
    output_file: str


class DataConfig(BaseModel):
    raw_dir: str = "data/raw"
    processed_dir: str = "data/processed"
    features_dir: str = "data/features"
    datasets_dir: str = "data/datasets"
    sources: dict[str, DataSourceConfig]


class CleaningConfig(BaseModel):
    remove_duplicates: bool = True
    normalize_urls: bool = True
    min_url_length: int = 10
    max_url_length: int = 2048
    drop_private_ips: bool = True
    drop_localhost: bool = True
    output_file: str


class ValidationConfig(BaseModel):
    max_missing_ratio: float = 0.20
    required_columns: list[str] = ["url", "label"]
    valid_labels: list[int] = [0, 1]
    report_dir: str


class BalancingConfig(BaseModel):
    strategy: str = "smote"
    target_ratio: float = 1.0
    smote_k_neighbors: int = 5
    output_file: str

    @field_validator("strategy")
    @classmethod
    def check_strategy(cls, v: str) -> str:
        allowed = {"none", "undersample", "oversample", "smote"}
        if v not in allowed:
            raise ValueError(f"strategy must be one of {allowed}")
        return v


class FeaturesConfig(BaseModel):
    url_features: bool = True
    whois_features: bool = True
    whois_timeout_seconds: int = 8
    ssl_features: bool = True
    ssl_timeout_seconds: int = 8
    content_features: bool = False
    content_timeout_seconds: int = 15
    max_workers: int = 20
    output_file: str


class SplitConfig(BaseModel):
    train_ratio: float = 0.70
    val_ratio: float = 0.15
    test_ratio: float = 0.15
    stratify: bool = True
    output_dir: str

    @model_validator(mode="after")
    def check_sum(self) -> "SplitConfig":
        total = round(self.train_ratio + self.val_ratio + self.test_ratio, 9)
        if abs(total - 1.0) > 1e-9:
            raise ValueError(f"train+val+test must equal 1.0, got {total}")
        return self


class VersioningConfig(BaseModel):
    enabled: bool = True
    dvc_remote: str = ""
    version_file: str = "data/.dataset_version.json"


class LoggingConfig(BaseModel):
    level: str = "INFO"
    log_dir: str = "logs/pipeline"
    max_bytes: int = 10_485_760
    backup_count: int = 5
    format: str = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"


class EDAConfig(BaseModel):
    output_dir: str = "notebooks/eda_outputs"
    figure_dpi: int = 150
    figure_format: str = "png"


class ReportingConfig(BaseModel):
    output_dir: str = "data/processed/quality_reports"
    export_formats: list[str] = ["html", "csv", "json"]


class ProjectConfig(BaseModel):
    name: str = "PhishGuard"
    version: str = "1.0.0"
    random_seed: int = 42


class PipelineConfig(BaseModel):
    project:    ProjectConfig
    data:       DataConfig
    cleaning:   CleaningConfig
    validation: ValidationConfig
    balancing:  BalancingConfig
    features:   FeaturesConfig
    split:      SplitConfig
    versioning: VersioningConfig = Field(default_factory=VersioningConfig)
    logging:    LoggingConfig     = Field(default_factory=LoggingConfig)
    eda:        EDAConfig         = Field(default_factory=EDAConfig)
    reporting:  ReportingConfig   = Field(default_factory=ReportingConfig)


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------

DEFAULT_CONFIG = Path(__file__).parents[2] / "configs" / "pipeline_config.yaml"


@lru_cache(maxsize=1)
def get_config(path: str | Path = DEFAULT_CONFIG) -> PipelineConfig:
    """Load, validate, and cache PipelineConfig from YAML."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Config not found: {p.absolute()}")
    with p.open("r", encoding="utf-8") as fh:
        raw: dict[str, Any] = yaml.safe_load(fh)
    # Env-var overrides: PHISHGUARD__SECTION__KEY=val
    for key, val in os.environ.items():
        if key.upper().startswith("PHISHGUARD__"):
            parts = key[len("PHISHGUARD__"):].lower().split("__", 1)
            if len(parts) == 2 and parts[0] in raw:
                raw[parts[0]][parts[1]] = val
    return PipelineConfig(**raw)


# ---------------------------------------------------------------------------
# Logger factory
# ---------------------------------------------------------------------------

def get_logger(name: str, config: PipelineConfig | None = None) -> logging.Logger:
    """Return a module-level logger with rotating file + console handlers."""
    if config is None:
        try:
            config = get_config()
        except Exception:
            config = None

    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    level = (config.logging.level if config else "INFO").upper()
    fmt   = config.logging.format if config else "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    logger.setLevel(level)
    formatter = logging.Formatter(fmt, datefmt="%Y-%m-%d %H:%M:%S")

    # Console handler
    ch = logging.StreamHandler()
    ch.setFormatter(formatter)
    logger.addHandler(ch)

    # Rotating file handler
    if config:
        log_dir = Path(config.logging.log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            log_dir / "pipeline.log",
            maxBytes=config.logging.max_bytes,
            backupCount=config.logging.backup_count,
            encoding="utf-8",
        )
        fh.setFormatter(formatter)
        logger.addHandler(fh)

    return logger
