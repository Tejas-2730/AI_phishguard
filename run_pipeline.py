"""
PhishGuard – End-to-End Dataset Pipeline Orchestrator
=======================================================
Entry point: python run_pipeline.py [--config PATH] [--skip-download] [--stages STAGES]

Pipeline stages (run in order by default):
  download · merge · clean · validate · balance_analysis
  extract  · split · balance_train · store · report · eda · version

Examples:
  python run_pipeline.py                             # full pipeline
  python run_pipeline.py --skip-download             # reuse cached raw data
  python run_pipeline.py --stages clean,validate,extract,split,store
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from src.utils.config import get_config, get_logger
from src.data_pipeline.connectors.source_connectors import get_connector
from src.data_pipeline.cleaners.data_cleaner import DataCleaner
from src.data_pipeline.validators.data_validator import DataValidator
from src.data_pipeline.balancers.data_balancer import DataBalancer
from src.data_pipeline.splitter import DataSplitter, FeatureStore, DataQualityReporter
from src.data_pipeline.versioning.dataset_versioner import DatasetVersioner
from src.feature_engineering.extractors.feature_extractor import FeatureExtractor

logger = get_logger(__name__)

ALL_STAGES = [
    "download", "merge", "clean", "validate", "balance_analysis",
    "extract", "split", "balance_train", "store", "report", "eda", "version",
]

# ── Stage helpers ─────────────────────────────────────────────────────────────

def stage_download(config) -> dict[str, pd.DataFrame]:
    logger.info("══ STAGE 1: DOWNLOAD ══")
    dfs: dict[str, pd.DataFrame] = {}
    for name, src_cfg in config.data.sources.items():
        t0 = time.monotonic()
        connector = get_connector(name, src_cfg)
        df = connector.download()
        connector.save(df)
        dfs[name] = df
        logger.info("  %-10s %d records  (%.1fs)", name, len(df), time.monotonic() - t0)
    return dfs


def stage_load_from_disk(config) -> dict[str, pd.DataFrame]:
    logger.info("══ STAGE 1: LOAD FROM DISK ══")
    dfs: dict[str, pd.DataFrame] = {}
    for name, src_cfg in config.data.sources.items():
        path = Path(src_cfg.output_file)
        if not path.exists():
            logger.warning("  %s not found at %s – skipping", name, path)
            continue
        df = pd.read_parquet(path) if path.suffix == ".parquet" else pd.read_csv(path)
        dfs[name] = df
        logger.info("  %-10s %d records from %s", name, len(df), path)
    return dfs


def stage_merge(source_dfs: dict[str, pd.DataFrame], config) -> pd.DataFrame:
    logger.info("══ STAGE 2: MERGE ══")
    dfs = [df for df in source_dfs.values() if not df.empty]
    if not dfs:
        raise RuntimeError("No source data available")
    merged = pd.concat(dfs, ignore_index=True)
    logger.info("Merged %d sources → %d total records", len(source_dfs), len(merged))
    ckpt = Path(config.data.raw_dir) / "merged_raw.parquet"
    ckpt.parent.mkdir(parents=True, exist_ok=True)
    merged.to_parquet(ckpt, index=False)
    return merged


def stage_clean(raw_df: pd.DataFrame, config) -> pd.DataFrame:
    logger.info("══ STAGE 3: CLEAN ══")
    cleaner = DataCleaner(config.cleaning)
    clean_df, report = cleaner.clean(raw_df)
    ckpt = Path(config.cleaning.output_file)
    ckpt.parent.mkdir(parents=True, exist_ok=True)
    clean_df.to_parquet(ckpt, index=False)
    return clean_df


def stage_validate(clean_df: pd.DataFrame, config) -> pd.DataFrame:
    logger.info("══ STAGE 4: VALIDATE ══")
    validator = DataValidator(config.validation)
    valid_df, report = validator.validate(clean_df)
    report.save(config.validation.report_dir)
    if not report.is_valid:
        logger.warning("Dataset failed validation checks – continuing (research mode)")
    return valid_df


def stage_balance_analysis(valid_df: pd.DataFrame, config) -> None:
    logger.info("══ STAGE 5: BALANCE ANALYSIS ══")
    counts = valid_df["label"].value_counts()
    p, l = int(counts.get(1, 0)), int(counts.get(0, 0))
    ratio = max(p, l) / max(min(p, l), 1)
    logger.info("Phishing: %d  Legitimate: %d  Imbalance ratio: %.2f:1", p, l, ratio)
    if ratio > 2.0:
        logger.warning("Significant imbalance – strategy '%s' will be applied to train set",
                       config.balancing.strategy)


def stage_extract(valid_df: pd.DataFrame, config) -> pd.DataFrame:
    logger.info("══ STAGE 6: FEATURE EXTRACTION ══")
    extractor = FeatureExtractor(config.features)
    feature_df = extractor.extract(valid_df)
    ckpt = Path(config.features.output_file)
    ckpt.parent.mkdir(parents=True, exist_ok=True)
    feature_df.to_parquet(ckpt, index=False)
    logger.info("Feature dataset: %d rows × %d cols → %s", len(feature_df), len(feature_df.columns), ckpt)
    return feature_df


def stage_split(feature_df: pd.DataFrame, config) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    logger.info("══ STAGE 7: SPLIT ══")
    splitter = DataSplitter(config.split)
    return splitter.split(feature_df)


def stage_balance_train(train_df: pd.DataFrame, config) -> pd.DataFrame:
    logger.info("══ STAGE 8: BALANCE TRAINING SET ══")
    META = {"url","label","source","rank","phish_id","verified","online",
            "submission_time","domain","analysis_id"}
    meta_cols = [c for c in train_df.columns if c in META]
    feat_cols = [c for c in train_df.columns
                 if c not in META and train_df[c].dtype in
                 (np.float64, np.float32, np.int64, np.int32, bool)]
    if not feat_cols:
        logger.warning("No numeric feature columns found – returning train set unchanged")
        return train_df
    X = train_df[feat_cols].copy()
    y = train_df["label"].copy()
    balancer = DataBalancer(config.balancing)
    X_bal, y_bal, _ = balancer.balance(X, y)
    result = X_bal.copy()
    result["label"] = y_bal.values
    logger.info("Balanced train: %d rows", len(result))
    return result


def stage_store(train_df, val_df, test_df, feature_df, config) -> None:
    logger.info("══ STAGE 9: STORE ══")
    store = FeatureStore(config.split.output_dir)
    store.save_split(train_df, val_df, test_df)
    store.save_full(feature_df)


def stage_report(feature_df: pd.DataFrame, config) -> None:
    logger.info("══ STAGE 10: QUALITY REPORTS ══")
    reporter = DataQualityReporter(config.reporting)
    reporter.generate(feature_df, stage="feature_dataset")


def stage_eda(feature_df: pd.DataFrame, config) -> None:
    logger.info("══ STAGE 11: EDA PLOTS ══")
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        eda_dir = Path(config.eda.output_dir)
        eda_dir.mkdir(parents=True, exist_ok=True)

        # Class distribution
        counts = feature_df["label"].value_counts().sort_index()
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar(["Legitimate (0)", "Phishing (1)"], counts.values,
               color=["#4CAF50", "#f44336"])
        ax.set_title("Class Distribution"); ax.set_ylabel("Count")
        for i, v in enumerate(counts.values):
            ax.text(i, v + 50, f"{v:,}", ha="center", fontweight="bold")
        plt.tight_layout()
        plt.savefig(eda_dir / "class_distribution.png", dpi=config.eda.figure_dpi); plt.close()

        # URL length distribution
        if "url_length" in feature_df.columns:
            fig, ax = plt.subplots(figsize=(8, 4))
            for lbl, col, nm in [(0,"#4CAF50","Legitimate"),(1,"#f44336","Phishing")]:
                s = feature_df[feature_df["label"]==lbl]["url_length"].dropna()
                ax.hist(s, bins=50, alpha=0.6, color=col, label=nm)
            ax.set_title("URL Length Distribution"); ax.set_xlabel("Length"); ax.legend()
            plt.tight_layout()
            plt.savefig(eda_dir / "url_length_dist.png", dpi=config.eda.figure_dpi); plt.close()

        # Correlation heatmap (top 20 features by correlation with label)
        num_df = feature_df.select_dtypes(include="number")
        if "label" in num_df.columns and len(num_df.columns) >= 3:
            import seaborn as sns
            top = num_df.corr()["label"].abs().sort_values(ascending=False).head(20).index.tolist()
            fig, ax = plt.subplots(figsize=(14, 12))
            sns.heatmap(num_df[top].corr().round(2), annot=True, fmt=".2f",
                        cmap="coolwarm", center=0, ax=ax, linewidths=0.5, annot_kws={"size":8})
            ax.set_title("Feature Correlation Heatmap (Top 20)")
            plt.tight_layout()
            plt.savefig(eda_dir / "correlation_heatmap.png", dpi=config.eda.figure_dpi); plt.close()

        logger.info("EDA plots → %s", eda_dir)
    except ImportError as exc:
        logger.warning("EDA skipped: %s", exc)


def stage_version(feature_df: pd.DataFrame, config) -> None:
    logger.info("══ STAGE 12: VERSION DATASET ══")
    versioner = DatasetVersioner(config.versioning)
    version = versioner.create_version(feature_df, config.features.output_file)
    versioner.save_manifest()
    if config.versioning.enabled:
        versioner.dvc_commit_and_push()
    logger.info("Dataset version: %s", version)


# ── Main ──────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="PhishGuard Dataset Pipeline")
    p.add_argument("--config", default="configs/pipeline_config.yaml")
    p.add_argument("--skip-download", action="store_true")
    p.add_argument("--stages", default=None,
                   help="Comma-separated stage names (default: all)")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    config = get_config(args.config)
    np.random.seed(config.project.random_seed)
    random.seed(config.project.random_seed)

    run = set(args.stages.split(",")) if args.stages else set(ALL_STAGES)
    logger.info("PhishGuard Pipeline v%s  seed=%d  stages=%s",
                config.project.version, config.project.random_seed,
                ",".join(s for s in ALL_STAGES if s in run))

    t_start = time.monotonic()

    # 1. Download / load
    if "download" in run:
        source_dfs = stage_load_from_disk(config) if args.skip_download else stage_download(config)
    else:
        source_dfs = stage_load_from_disk(config)

    # 2. Merge
    raw_df = stage_merge(source_dfs, config) if "merge" in run else (
        pd.read_parquet(Path(config.data.raw_dir) / "merged_raw.parquet")
    )

    # 3. Clean
    clean_df = stage_clean(raw_df, config) if "clean" in run else (
        pd.read_parquet(config.cleaning.output_file)
    )

    # 4. Validate
    valid_df = stage_validate(clean_df, config) if "validate" in run else clean_df

    # 5. Balance analysis (pre-split, informational only)
    if "balance_analysis" in run:
        stage_balance_analysis(valid_df, config)

    # 6. Feature extraction
    feature_df = stage_extract(valid_df, config) if "extract" in run else (
        pd.read_parquet(config.features.output_file)
    )

    # 7. Split
    if "split" in run:
        train_df, val_df, test_df = stage_split(feature_df, config)
    else:
        store = FeatureStore(config.split.output_dir)
        train_df, val_df, test_df = store.load("train"), store.load("val"), store.load("test")

    # 8. Balance training set
    balanced_train = stage_balance_train(train_df, config) if "balance_train" in run else train_df

    # 9–12. Store, report, EDA, version
    if "store"   in run: stage_store(balanced_train, val_df, test_df, feature_df, config)
    if "report"  in run: stage_report(feature_df, config)
    if "eda"     in run: stage_eda(feature_df, config)
    if "version" in run: stage_version(feature_df, config)

    elapsed = time.monotonic() - t_start
    logger.info("Pipeline complete in %.1fs (%.1f min)", elapsed, elapsed/60)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logger.warning("Pipeline interrupted by user")
        sys.exit(1)
    except Exception as exc:
        logger.exception("Pipeline failed: %s", exc)
        sys.exit(2)
