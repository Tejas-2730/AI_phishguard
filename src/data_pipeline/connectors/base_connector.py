"""
PhishGuard – Base Connector
=============================
Abstract base for all data-source connectors.
Provides HTTP download with exponential-backoff retry, progress tracking,
and uniform save(DataFrame → file) logic.
"""

from __future__ import annotations

import abc
import time
from pathlib import Path

import pandas as pd
from httpx import Response

from src.services.intelligence_v2.http_client import IntelligenceHttpClient
from src.utils.config import DataSourceConfig, get_logger

logger = get_logger(__name__)


class BaseConnector(abc.ABC):
    """
    Contract every data-source connector must fulfil:
      download() → pd.DataFrame  (columns: url, label, source, ...)
      save(df)   → Path

    _parse_response() is the only abstract method sub-classes must implement.
    """

    def __init__(self, source_name: str, cfg: DataSourceConfig) -> None:
        self.source_name = source_name
        self.config = cfg
        self._http = IntelligenceHttpClient.get_instance()

    # ── public ────────────────────────────────────────────────────────────

    def download(self) -> pd.DataFrame:
        """Download, parse, post-process, and return a clean DataFrame."""
        logger.info("[%s] Downloading from %s", self.source_name, self.config.url)
        response = self._fetch_with_retry(self.config.url)
        df = self._parse_response(response)
        df = self._post_process(df)
        logger.info("[%s] %d records (label=%d)", self.source_name, len(df), self.config.label)
        return df

    def save(self, df: pd.DataFrame) -> Path:
        """Persist DataFrame to configured output path (CSV or Parquet)."""
        out = Path(self.config.output_file)
        out.parent.mkdir(parents=True, exist_ok=True)
        suffix = out.suffix.lower()
        if suffix == ".parquet":
            df.to_parquet(out, index=False, engine="pyarrow")
        else:
            df.to_csv(out, index=False)
        logger.info("[%s] Saved %d records → %s", self.source_name, len(df), out)
        return out

    # ── abstract ──────────────────────────────────────────────────────────

    @abc.abstractmethod
    def _parse_response(self, response: Response) -> pd.DataFrame:
        """Parse HTTP response into DataFrame with at least [url, label] columns."""

    # ── private ───────────────────────────────────────────────────────────

    def _fetch_with_retry(self, url: str) -> Response:
        """GET url with exponential back-off retry via IntelligenceHttpClient."""
        cfg = self.config
        last_exc: Exception | None = None
        for attempt in range(1, cfg.retry_attempts + 1):
            try:
                logger.debug("[%s] GET %s (attempt %d/%d)", self.source_name, url, attempt, cfg.retry_attempts)
                r = self._http.get_sync(url, timeout=cfg.timeout_seconds, source=self.source_name)
                if r is None:
                    raise RuntimeError("Request returned None")
                r.raise_for_status()
                return r
            except Exception as exc:
                logger.warning("[%s] Request failed attempt %d/%d: %s", self.source_name, attempt, cfg.retry_attempts, exc)
                last_exc = exc
            if attempt < cfg.retry_attempts:
                sleep = cfg.retry_backoff_seconds * attempt
                logger.debug("[%s] Sleeping %ds before retry", self.source_name, sleep)
                time.sleep(sleep)
        raise RuntimeError(f"[{self.source_name}] All {cfg.retry_attempts} attempts failed") from last_exc

    def _post_process(self, df: pd.DataFrame) -> pd.DataFrame:
        """Enforce label dtype, cap max_records, drop null/empty URLs."""
        if "label" not in df.columns:
            df = df.copy()
            df["label"] = self.config.label
        df["label"] = df["label"].astype(int)
        df = df.dropna(subset=["url"])
        df = df[df["url"].astype(str).str.strip() != ""]
        if len(df) > self.config.max_records:
            df = df.sample(n=self.config.max_records, random_state=42)
        return df.reset_index(drop=True)
