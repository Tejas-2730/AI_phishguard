"""
PhishGuard – Popularity Intelligence Engine V2
===============================================
Evidence-driven popularity intelligence using the new PopularityEngine.

Completely replaces the old implementation that relied on:
  - hardcoded brand lists (35 brands with static scores)
  - fabricated traffic estimates
  - fake user counts, backlink counts, indexed pages
  - manually assigned reputation values

Now collects REAL evidence from:
  - Tranco ranking (local dataset)
  - Wikipedia API (free)
  - GitHub API (free)
  - Domain history (reuses WHOIS)
  - Organization signals (reuses business analysis)
  - Search presence (reuses HTTP data)

Every score is backed by collected evidence with confidence, freshness, and source.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from src.services.popularity.popularity_engine import PopularityEngine

logger = logging.getLogger(__name__)


class PopularityIntelligenceV2:
    """
    Evidence-driven popularity intelligence collector.

    Delegates to PopularityEngine which uses modular evidence collectors
    to gather real data from Tranco, Wikipedia, GitHub, and existing services.

    Never hardcodes brands. Never fabricates data. Every score is evidence-driven.
    """

    def __init__(self, engine: Optional[PopularityEngine] = None):
        self._engine = engine or PopularityEngine()

    def analyze(
        self,
        domain: str,
        html_body: str = "",
        whois_data: Optional[Dict[str, Any]] = None,
        business_data: Optional[Dict[str, Any]] = None,
        http_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Analyze popularity signals using real evidence.

        Args:
            domain: The domain being analyzed
            html_body: Page HTML content (already fetched)
            whois_data: WHOIS data (already collected)
            business_data: Business analysis data (already collected)
            http_data: HTTP response data (already collected)

        Returns:
            Dict with popularity intelligence — all evidence-driven.
            Includes backward-compatible fields plus detailed evidence.
        """
        whois_data = whois_data or {}
        http_data = http_data or {}
        t_start = datetime.now(timezone.utc)

        # Run the evidence-driven analysis
        result = self._engine.analyze(
            domain=domain,
            html_body=html_body,
            whois_data=whois_data,
            business_data=business_data,
            http_data=http_data,
        )

        t_end = datetime.now(timezone.utc)
        execution_time_ms = round((t_end - t_start).total_seconds() * 1000, 2)

        # Extract company name from business data for backward compat
        company_name = None
        if business_data:
            company_name = business_data.get("company_name")

        # Build backward-compatible V2 output with evidence-driven values
        evidence = result.get("evidence", {})
        sources_detail = result.get("sources_detail", {})

        social_media_count = 0
        social_media = {}
        if evidence.get("search_presence") and evidence["search_presence"].get("raw_data"):
            social_platforms = evidence["search_presence"]["raw_data"].get("social_platforms", [])
            social_media_count = len(social_platforms)
            # Only include actual social links, never fabricate URLs
            social_media = {p: p for p in social_platforms}

        # Build the enhanced output
        output = {
            # Backward compatible fields (evidence-driven)
            "popularity_score": result["popularity_score"],
            "market_presence": result["popularity_level_label"],
            "traffic_confidence": result["traffic_confidence"],
            "brand_recognition": float(result["brand_recognition"]),

            # Evidence-driven enhanced fields (replacing old fabricated ones)
            "brand_name": company_name or domain.split(".")[0].capitalize(),
            "company_name": company_name,
            "popularity_confidence": result["popularity_confidence_label"],
            "popularity_level": result["popularity_level"],

            # Evidence detail
            "evidence": result["evidence"],
            "evidence_scores": result.get("evidence_scores", {}),
            "evidence_confidence": result.get("evidence_confidence", 0),
            "sources_available": result.get("sources_available", 0),
            "sources_total": result.get("sources_total", 0),
            "sources_detail": sources_detail,

            # Reasoning (why this score)
            "reasoning": result.get("reasoning", []),
            "summary": result.get("summary", ""),

            # Social media presence (from HTML evidence, not fabricated)
            "social_media_presence": social_media,
            "social_media_count": social_media_count,

            # Never fabricate these — mark as unavailable
            "estimated_monthly_visits": None,
            "estimated_users": None,
            "backlink_estimate": None,
            "referring_domains_estimate": None,
            "indexed_pages_estimate": None,
            "brand_age_years": None,
            "wikipedia_exists": evidence.get("wikipedia", {}).get("available", False),
            "official_verified": None,
            "github_organization": evidence.get("github", {}).get("value"),

            # Quality & Confidence (evidence-driven)
            "brand_reputation_score": result["brand_recognition"],
            "search_popularity": result["popularity_score"],
            "historical_popularity": None,  # Not available without historical data

            # Normalized evidence format (for evidence_quality_engine)
            "score": result["popularity_score"],
            "confidence": int(result["popularity_confidence"] * 100),
            "quality": result["popularity_score"],
            "raw_evidence": {
                "domain": domain,
                "tranco_available": sources_detail.get("tranco", {}).get("available", False),
                "wikipedia_available": sources_detail.get("wikipedia", {}).get("available", False),
                "github_available": sources_detail.get("github", {}).get("available", False),
            },
            "normalized_evidence": {
                "popularity_score": result["popularity_score"],
                "brand_recognition": result["brand_recognition"],
                "social_media_count": social_media_count,
                "sources_available": result.get("sources_available", 0),
            },
            "reason": result.get("summary", f"Popularity score: {result['popularity_score']}/100"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "popularity_v2",
            "errors": [],
            "warnings": [] if result["popularity_confidence"] >= 0.3 else ["Limited popularity evidence available"],
            "execution_time_ms": execution_time_ms,
            "success": True,
        }

        return output
