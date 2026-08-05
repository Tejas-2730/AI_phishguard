"""
PhishGuard – Dataset Splitter, Feature Store & Quality Reporter
=================================================================
DataSplitter      – stratified 70/15/15 split (two-pass to respect all three ratios)
FeatureStore      – save/load Parquet + CSV splits with a clean directory layout
DataQualityReporter – HTML/CSV/JSON quality reports for research paper Table 1
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd
from sklearn.model_selection import train_test_split

from src.utils.config import ReportingConfig, SplitConfig, get_logger

logger = get_logger(__name__)


# ── DataSplitter ──────────────────────────────────────────────────────────────

class DataSplitter:
    """
    Stratified 70/15/15 split.

    Two-pass strategy:
      Pass 1: full → temp_train + test     (test_ratio)
      Pass 2: temp_train → train + val     (val_ratio / (train_ratio + val_ratio))

    Usage:
        splitter = DataSplitter(config.split)
        train_df, val_df, test_df = splitter.split(feature_df)
    """

    def __init__(self, config: SplitConfig) -> None:
        self.config = config

    def split(
        self, df: pd.DataFrame, label_col: str = "label"
    ) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
        cfg = self.config
        val_frac = cfg.val_ratio / (cfg.train_ratio + cfg.val_ratio)

        temp_train, test_df = train_test_split(
            df,
            test_size=cfg.test_ratio,
            stratify=df[label_col] if cfg.stratify else None,
            random_state=42,
        )
        train_df, val_df = train_test_split(
            temp_train,
            test_size=val_frac,
            stratify=temp_train[label_col] if cfg.stratify else None,
            random_state=42,
        )

        logger.info("Split – train: %d  val: %d  test: %d", len(train_df), len(val_df), len(test_df))
        self._log_distributions(train_df, val_df, test_df, label_col)

        return (
            train_df.reset_index(drop=True),
            val_df.reset_index(drop=True),
            test_df.reset_index(drop=True),
        )

    def _log_distributions(
        self, train: pd.DataFrame, val: pd.DataFrame, test: pd.DataFrame, col: str
    ) -> None:
        for name, split in [("train", train), ("val", val), ("test", test)]:
            counts = split[col].value_counts()
            p, l = counts.get(1, 0), counts.get(0, 0)
            n = len(split)
            logger.info("  %5s  phishing: %d (%.1f%%)  legitimate: %d (%.1f%%)",
                        name, p, 100*p/n, l, 100*l/n)


# ── FeatureStore ─────────────────────────────────────────────────────────────

class FeatureStore:
    """
    Persists feature-engineered splits.

    Layout under output_dir:
        train/train.parquet   train/train.csv
        val/val.parquet       val/val.csv
        test/test.parquet     test/test.csv
        full/feature_dataset.parquet
    """

    def __init__(self, output_dir: str) -> None:
        self.root = Path(output_dir)

    def save_split(
        self,
        train: pd.DataFrame,
        val:   pd.DataFrame,
        test:  pd.DataFrame,
    ) -> None:
        for name, df in [("train", train), ("val", val), ("test", test)]:
            sub = self.root / name
            sub.mkdir(parents=True, exist_ok=True)
            df.to_parquet(sub / f"{name}.parquet", index=False, engine="pyarrow")
            df.to_csv(sub / f"{name}.csv", index=False)
            logger.info("Saved %-5s → %s  (%d rows × %d cols)", name, sub, len(df), len(df.columns))

    def save_full(self, df: pd.DataFrame, name: str = "feature_dataset") -> Path:
        sub = self.root / "full"
        sub.mkdir(parents=True, exist_ok=True)
        path = sub / f"{name}.parquet"
        df.to_parquet(path, index=False, engine="pyarrow")
        logger.info("Saved full dataset → %s  (%d rows)", path, len(df))
        return path

    def load(self, split: str) -> pd.DataFrame:
        """Load 'train', 'val', 'test', or 'full' split from Parquet."""
        if split == "full":
            path = self.root / "full" / "feature_dataset.parquet"
        else:
            path = self.root / split / f"{split}.parquet"
        if not path.exists():
            raise FileNotFoundError(f"Split not found: {path}")
        df = pd.read_parquet(path, engine="pyarrow")
        logger.info("Loaded %s → %d rows", split, len(df))
        return df

    def list_available(self) -> list[str]:
        """Return list of split names available on disk."""
        available = []
        for name in ("train", "val", "test", "full"):
            if split == "full":
                p = self.root / "full" / "feature_dataset.parquet"
            else:
                p = self.root / name / f"{name}.parquet"
            if p.exists():
                available.append(name)
        return available


# ── DataQualityReporter ───────────────────────────────────────────────────────

@dataclass
class QualityStats:
    record_count:       int = 0
    phishing_count:     int = 0
    legitimate_count:   int = 0
    duplicate_count:    int = 0
    missing_value_stats: dict[str, Any] = field(default_factory=dict)
    feature_stats:       dict[str, Any] = field(default_factory=dict)
    label_distribution:  dict[str, Any] = field(default_factory=dict)


class DataQualityReporter:
    """
    Generates HTML/CSV/JSON data quality reports.

    Usage:
        reporter = DataQualityReporter(config.reporting)
        reporter.generate(feature_df, stage="post_extraction")
    """

    def __init__(self, config: ReportingConfig) -> None:
        self.config = config

    def generate(self, df: pd.DataFrame, stage: str = "pipeline") -> QualityStats:
        stats = self._compute(df)
        out = Path(self.config.output_dir) / stage
        out.mkdir(parents=True, exist_ok=True)
        fmts = self.config.export_formats
        if "json"  in fmts: self._json(stats, out, stage)
        if "csv"   in fmts: self._csv(df, out, stage)
        if "html"  in fmts: self._html(stats, df, out, stage)
        self._log(stats, stage)
        return stats

    # ── private ───────────────────────────────────────────────────────────

    def _compute(self, df: pd.DataFrame) -> QualityStats:
        s = QualityStats(record_count=len(df))
        if "label" in df.columns:
            c = df["label"].value_counts()
            s.phishing_count   = int(c.get(1, 0))
            s.legitimate_count = int(c.get(0, 0))
            s.label_distribution = {
                "phishing":       s.phishing_count,
                "legitimate":     s.legitimate_count,
                "phishing_pct":   round(100 * s.phishing_count  / max(len(df), 1), 2),
                "legitimate_pct": round(100 * s.legitimate_count / max(len(df), 1), 2),
            }
        if "url" in df.columns:
            s.duplicate_count = int(df["url"].duplicated().sum())
        miss = df.isnull().sum()
        miss_pct = (df.isnull().mean() * 100).round(2)
        s.missing_value_stats = {
            col: {"count": int(miss[col]), "pct": float(miss_pct[col])}
            for col in df.columns if miss[col] > 0
        }
        num_cols = [c for c in df.select_dtypes(include="number").columns if c != "label"]
        if num_cols:
            s.feature_stats = df[num_cols].describe().round(4).to_dict()
        return s

    def _json(self, s: QualityStats, out: Path, stage: str) -> None:
        path = out / f"{stage}_quality_report.json"
        data = {
            "stage": stage, "record_count": s.record_count,
            "phishing_count": s.phishing_count, "legitimate_count": s.legitimate_count,
            "duplicate_count": s.duplicate_count, "label_distribution": s.label_distribution,
            "missing_value_stats": s.missing_value_stats,
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        logger.info("Quality report (JSON) → %s", path)

    def _csv(self, df: pd.DataFrame, out: Path, stage: str) -> None:
        path = out / f"{stage}_summary.csv"
        df.describe(include="all").T.to_csv(path)
        logger.info("Quality report (CSV) → %s", path)

    def _html(self, s: QualityStats, df: pd.DataFrame, out: Path, stage: str) -> None:
        path = out / f"{stage}_quality_report.html"
        num_df = df.select_dtypes(include="number")
        desc_html = num_df.describe().round(4).to_html(classes="table", border=0)
        missing_table = (
            "<p>No missing values.</p>" if not s.missing_value_stats else
            "<table class='table'><tr><th>Column</th><th>Count</th><th>%</th></tr>"
            + "".join(f"<tr><td>{c}</td><td>{v['count']}</td><td>{v['pct']:.2f}%</td></tr>"
                      for c, v in s.missing_value_stats.items())
            + "</table>"
        )
        html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>PhishGuard Data Quality – {stage}</title>
<style>body{{font-family:Arial,sans-serif;margin:40px;color:#333}}
h1{{color:#1a237e}}h2{{color:#283593;border-bottom:1px solid #ccc}}
.stat{{display:inline-block;background:#e8eaf6;border-radius:8px;padding:12px 24px;margin:8px;font-size:1.1em}}
.stat strong{{display:block;font-size:1.6em;color:#1a237e}}
table.table{{border-collapse:collapse;width:100%;font-size:.9em;margin-top:8px}}
table.table th{{background:#283593;color:#fff;padding:8px}}
table.table td{{padding:6px 8px;border-bottom:1px solid #ddd}}
table.table tr:nth-child(even){{background:#f5f5f5}}</style></head><body>
<h1>PhishGuard – Data Quality Report</h1><p>Stage: <strong>{stage}</strong></p>
<div class="stat"><strong>{s.record_count:,}</strong>Total Records</div>
<div class="stat"><strong>{s.phishing_count:,}</strong>Phishing</div>
<div class="stat"><strong>{s.legitimate_count:,}</strong>Legitimate</div>
<div class="stat"><strong>{s.duplicate_count:,}</strong>Duplicates</div>
<h2>Missing Values</h2>{missing_table}
<h2>Feature Statistics</h2>{desc_html}
<p style="color:#999;font-size:.8em">PhishGuard Pipeline v1.0</p></body></html>"""
        path.write_text(html, encoding="utf-8")
        logger.info("Quality report (HTML) → %s", path)

    def _log(self, s: QualityStats, stage: str) -> None:
        logger.info("=== Quality Report [%s] ===", stage)
        logger.info("  Records    : %d", s.record_count)
        logger.info("  Phishing   : %d (%.1f%%)", s.phishing_count,
                    100 * s.phishing_count / max(s.record_count, 1))
        logger.info("  Legitimate : %d (%.1f%%)", s.legitimate_count,
                    100 * s.legitimate_count / max(s.record_count, 1))
        logger.info("  Duplicates : %d", s.duplicate_count)
        logger.info("  Cols w/NaN : %d", len(s.missing_value_stats))
