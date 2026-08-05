"""
PhishGuard – Data Cleaner
===========================
Applies 8 cleaning steps in order; each is a pure function (DataFrame → DataFrame).

Steps:
  1  drop_null_urls          – remove null/empty url rows
  2  normalize_url            – lowercase scheme+host, strip fragment, decode %XX
  3  filter_url_length        – enforce [min_len, max_len] char bounds
  4  filter_invalid_scheme    – keep only http:// and https://
  5  filter_private_ips       – drop RFC-1918/loopback/link-local hosts
  6  filter_localhost         – drop localhost / 127.x.x.x
  7  remove_duplicates        – deduplicate on (url, label); phishing wins on tie
  8  validate_labels          – keep only label ∈ {0, 1}
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse, urlunparse

import pandas as pd

from src.utils.config import CleaningConfig, get_logger

logger = get_logger(__name__)


@dataclass
class CleaningReport:
    initial_count: int = 0
    steps: dict[str, int] = field(default_factory=dict)

    @property
    def final_count(self) -> int:
        return self.initial_count - sum(self.steps.values())

    def log(self) -> None:
        logger.info("=== Cleaning Report ===")
        logger.info("  Initial rows : %d", self.initial_count)
        for step, removed in self.steps.items():
            logger.info("  %-35s: -%d", step, removed)
        removed_total = self.initial_count - self.final_count
        logger.info("  Final rows   : %d  (removed %d / %.1f%%)",
                    self.final_count, removed_total,
                    100 * removed_total / max(self.initial_count, 1))


# ── Individual steps ─────────────────────────────────────────────────────────

def drop_null_urls(df: pd.DataFrame) -> pd.DataFrame:
    before = len(df)
    df = df.dropna(subset=["url"])
    df = df[df["url"].astype(str).str.strip() != ""]
    logger.debug("drop_null_urls: -%d", before - len(df))
    return df


def normalize_url(url: str) -> str | None:
    """
    Normalize a URL string.
    Returns None if the URL cannot be parsed or has a non-http/s scheme.
    """
    try:
        url = unicodedata.normalize("NFC", unquote(url.strip()))
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return None
        netloc = parsed.netloc.lower()
        path = parsed.path
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/")
        return urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
    except Exception:
        return None


def apply_url_normalization(df: pd.DataFrame) -> pd.DataFrame:
    before = len(df)
    df = df.copy()
    df["url"] = df["url"].astype(str).apply(normalize_url)
    df = df.dropna(subset=["url"])
    logger.debug("normalize_url: -%d", before - len(df))
    return df


def filter_url_length(df: pd.DataFrame, min_len: int, max_len: int) -> pd.DataFrame:
    before = len(df)
    lengths = df["url"].str.len()
    df = df[(lengths >= min_len) & (lengths <= max_len)]
    logger.debug("filter_url_length[%d,%d]: -%d", min_len, max_len, before - len(df))
    return df


def filter_invalid_scheme(df: pd.DataFrame) -> pd.DataFrame:
    before = len(df)
    df = df[df["url"].str.startswith(("http://", "https://"))]
    logger.debug("filter_invalid_scheme: -%d", before - len(df))
    return df


def _is_private_ip(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").strip("[]").split(":")[0]
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def filter_private_ips(df: pd.DataFrame) -> pd.DataFrame:
    before = len(df)
    mask = ~df["url"].apply(_is_private_ip)
    df = df[mask]
    logger.debug("filter_private_ips: -%d", before - len(df))
    return df


def filter_localhost(df: pd.DataFrame) -> pd.DataFrame:
    before = len(df)
    pattern = re.compile(r"(?:https?://)?(?:localhost|127\.\d+\.\d+\.\d+)", re.IGNORECASE)
    df = df[~df["url"].str.contains(pattern)]
    logger.debug("filter_localhost: -%d", before - len(df))
    return df


def remove_duplicates(df: pd.DataFrame) -> pd.DataFrame:
    """
    Deduplicate on url. When the same URL appears with both labels,
    the phishing label (1) wins – conservative approach to avoid false-negative
    contamination in the training set.
    """
    before = len(df)
    df = df.sort_values("label", ascending=False).drop_duplicates(subset=["url"], keep="first")
    logger.debug("remove_duplicates: -%d", before - len(df))
    return df


def validate_labels(df: pd.DataFrame, valid: list[int] | None = None) -> pd.DataFrame:
    if valid is None:
        valid = [0, 1]
    before = len(df)
    df = df[df["label"].isin(valid)]
    logger.debug("validate_labels: -%d", before - len(df))
    return df


# ── Orchestrator ─────────────────────────────────────────────────────────────

class DataCleaner:
    """
    Runs all cleaning steps and returns (clean_df, CleaningReport).

    Usage:
        cleaner = DataCleaner(config.cleaning)
        clean_df, report = cleaner.clean(raw_df)
    """

    def __init__(self, config: CleaningConfig) -> None:
        self.config = config

    def clean(self, df: pd.DataFrame) -> tuple[pd.DataFrame, CleaningReport]:
        report = CleaningReport(initial_count=len(df))
        df = df.copy()
        cfg = self.config

        pipeline = [
            ("drop_null_urls",         lambda d: drop_null_urls(d)),
            ("normalize_url",          lambda d: apply_url_normalization(d) if cfg.normalize_urls else d),
            ("filter_url_length",      lambda d: filter_url_length(d, cfg.min_url_length, cfg.max_url_length)),
            ("filter_invalid_scheme",  lambda d: filter_invalid_scheme(d)),
            ("filter_private_ips",     lambda d: filter_private_ips(d) if cfg.drop_private_ips else d),
            ("filter_localhost",       lambda d: filter_localhost(d) if cfg.drop_localhost else d),
            ("remove_duplicates",      lambda d: remove_duplicates(d) if cfg.remove_duplicates else d),
            ("validate_labels",        lambda d: validate_labels(d)),
        ]

        running = len(df)
        for name, fn in pipeline:
            df = fn(df)
            report.steps[name] = running - len(df)
            running = len(df)

        df = df.reset_index(drop=True)
        report.log()
        return df, report
