"""
PhishGuard – Data Source Connectors
=====================================
PhishTankConnector  – JSON.BZ2 phishing feed
OpenPhishConnector  – plain-text URL feed
TrancoConnector     – ZIP → CSV rank+domain (legitimate)
UmbrellaConnector   – ZIP → CSV rank+domain (legitimate)
"""

from __future__ import annotations

import bz2
import io
import zipfile
from typing import Any

import pandas as pd
from httpx import Response

from src.data_pipeline.connectors.base_connector import BaseConnector
from src.utils.config import DataSourceConfig, get_logger

logger = get_logger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# PhishTank
# ─────────────────────────────────────────────────────────────────────────────

class PhishTankConnector(BaseConnector):
    """
    Downloads PhishTank's community-verified phishing URL database.

    Feed: http://data.phishtank.com/data/online-valid.json.bz2
    Format: BZ2-compressed JSON array
    Columns added: phish_id, verified, online, submission_time, source
    """

    def _parse_response(self, response: Response) -> pd.DataFrame:
        logger.info("[PhishTank] Decompressing BZ2 …")
        raw_bytes = b"".join(response.iter_bytes(chunk_size=65536))
        json_bytes = bz2.decompress(raw_bytes)

        import json
        records: list[dict[str, Any]] = json.loads(json_bytes)

        rows = []
        for entry in records:
            url = (entry.get("url") or "").strip()
            if not url:
                continue
            rows.append({
                "url":             url,
                "phish_id":        entry.get("phish_id"),
                "verified":        entry.get("verified") == "yes",
                "online":          entry.get("online") == "yes",
                "submission_time": entry.get("submission_time"),
                "source":          "phishtank",
                "label":           1,
            })

        df = pd.DataFrame(rows)
        logger.info("[PhishTank] Parsed %d raw records", len(df))
        return df


# ─────────────────────────────────────────────────────────────────────────────
# OpenPhish
# ─────────────────────────────────────────────────────────────────────────────

class OpenPhishConnector(BaseConnector):
    """
    Downloads the OpenPhish community feed (free tier).

    Feed: https://openphish.com/feed.txt
    Format: plain text, one URL per line, no header
    """

    def _parse_response(self, response: Response) -> pd.DataFrame:
        urls = [line.strip() for line in response.text.splitlines() if line.strip()]
        df = pd.DataFrame({"url": urls, "source": "openphish", "label": 1})
        logger.info("[OpenPhish] Parsed %d raw records", len(df))
        return df


# ─────────────────────────────────────────────────────────────────────────────
# Tranco
# ─────────────────────────────────────────────────────────────────────────────

class TrancoConnector(BaseConnector):
    """
    Downloads the Tranco top-1M legitimate domain list.

    Feed: https://tranco-list.eu/top-1m.csv.zip
    Format: ZIP → CSV (rank, domain) with no header

    Architecture note:
      Only the top max_records domains are used. Higher-rank domains are more
      reliably legitimate; tail entries include parked/expired pages that could
      introduce label noise.
    """

    def _parse_response(self, response: Response) -> pd.DataFrame:
        logger.info("[Tranco] Extracting ZIP …")
        with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
            with zf.open(zf.namelist()[0]) as csv_file:
                raw = pd.read_csv(csv_file, header=None, names=["rank", "domain"],
                                  dtype={"rank": int, "domain": str})
        df = pd.DataFrame({
            "url":    "https://" + raw["domain"].str.strip(),
            "domain": raw["domain"].str.strip(),
            "rank":   raw["rank"],
            "source": "tranco",
            "label":  0,
        })
        logger.info("[Tranco] Parsed %d raw records", len(df))
        return df


# ─────────────────────────────────────────────────────────────────────────────
# Cisco Umbrella
# ─────────────────────────────────────────────────────────────────────────────

class UmbrellaConnector(BaseConnector):
    """
    Downloads the Cisco Umbrella top-1M domain list.

    Feed: http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip
    Format: ZIP → CSV (rank, domain) with no header
    """

    def _parse_response(self, response: Response) -> pd.DataFrame:
        logger.info("[Umbrella] Extracting ZIP …")
        with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
            with zf.open(zf.namelist()[0]) as csv_file:
                raw = pd.read_csv(csv_file, header=None, names=["rank", "domain"],
                                  dtype={"rank": int, "domain": str})
        df = pd.DataFrame({
            "url":    "https://" + raw["domain"].str.strip(),
            "domain": raw["domain"].str.strip(),
            "rank":   raw["rank"],
            "source": "umbrella",
            "label":  0,
        })
        logger.info("[Umbrella] Parsed %d raw records", len(df))
        return df


# ─────────────────────────────────────────────────────────────────────────────
# Registry
# ─────────────────────────────────────────────────────────────────────────────

CONNECTOR_REGISTRY: dict[str, type[BaseConnector]] = {
    "phishtank": PhishTankConnector,
    "openphish": OpenPhishConnector,
    "tranco":    TrancoConnector,
    "umbrella":  UmbrellaConnector,
}


def get_connector(source_name: str, cfg: DataSourceConfig) -> BaseConnector:
    """Return the right connector instance for *source_name*."""
    cls = CONNECTOR_REGISTRY.get(source_name)
    if cls is None:
        raise KeyError(f"Unknown source {source_name!r}. Available: {list(CONNECTOR_REGISTRY)}")
    return cls(source_name, cfg)
