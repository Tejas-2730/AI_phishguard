"""
PhishGuard – Popularity Signals Service
=========================================
Thin delegate to the new evidence-driven PopularityEngine (popularity_engine.py).

This file exists for backward compatibility. All new code should use
PopularityEngine directly from popularity_engine.py.

RULES:
  - NEVER hardcodes brand lists
  - NEVER invents traffic/user/backlink data
  - NEVER assigns scores without evidence
  - Every output is backed by collected evidence
"""

import logging
from typing import Any, Dict, Optional

from src.services.popularity.popularity_engine import PopularityEngine

logger = logging.getLogger(__name__)


class PopularitySignalsService:
    """
    Popularity signals service backed by the evidence-driven PopularityEngine.

    Delegates all analysis to PopularityEngine which uses modular collectors
    (Tranco, Wikipedia, GitHub, Domain History, Organization, Search Presence)
    to gather real evidence before computing any score.

    Backward compatible: returns all legacy fields plus new evidence fields.
    """

    def __init__(self, engine: Optional[PopularityEngine] = None):
        self._engine = engine or PopularityEngine()

    def estimate_popularity(
        self,
        domain: str,
        html_body: str = "",
        whois_data: Optional[Dict[str, Any]] = None,
        business_data: Optional[Dict[str, Any]] = None,
        http_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Estimate popularity using real evidence from multiple sources.

        Args:
            domain: Domain to analyze (e.g., "google.com")
            html_body: Page HTML content (already fetched by HTTP service)
            whois_data: WHOIS data (already collected by WHOIS service)
            business_data: Business analysis data (already collected by business service)
            http_data: HTTP response data (already collected by HTTP service)

        Returns:
            Dict with popularity analysis including:
              - popularity_score (0-100, backward compatible)
              - market_presence (string, backward compatible)
              - traffic_confidence (string, backward compatible)
              - brand_recognition (float, backward compatible)
              - evidence detail and confidence scores
        """
        return self._engine.analyze(
            domain=domain,
            html_body=html_body,
            whois_data=whois_data,
            business_data=business_data,
            http_data=http_data,
        )

    def get_engine(self) -> PopularityEngine:
        """Get the underlying PopularityEngine instance."""
        return self._engine
