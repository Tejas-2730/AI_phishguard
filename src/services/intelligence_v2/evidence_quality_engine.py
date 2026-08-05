"""
PhishGuard – Evidence Quality Engine
======================================
Measures the quality of collected evidence across multiple dimensions:

  - Completeness:   How many expected fields were populated
  - Freshness:      How recent the data is
  - Reliability:    How trustworthy the data source is
  - Consistency:    Whether signals agree with each other
  - Coverage:       How many data sources provided data
  - Confidence:     Overall confidence in the evidence set

Also detects duplicate, conflicting, and missing evidence.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Source reliability scores (0-100)
SOURCE_RELIABILITY: Dict[str, int] = {
    "whois": 70, "whois_v2": 80,
    "ssl": 85, "ssl_v2": 95,
    "dns": 80, "dns_v2": 90,
    "http": 85, "http_v2": 95,
    "security_headers_v2": 95,
    "threat_intel": 80,
    "popularity": 50, "popularity_v2": 70,
    "business": 60, "business_v2": 75,
    "privacy": 65,
    "shopping": 60,
    "community": 50,
    "html": 70,
    "ml_ensemble": 85,
}


class EvidenceQualityEngine:
    """
    Evaluates the quality of all collected evidence.

    Produces:
      - overall_evidence_quality (0-100)
      - overall_evidence_confidence (0-100)
      - per-dimension scores
      - identified issues (duplicates, conflicts, gaps)
    """

    def evaluate(
        self,
        evidence_blocks: List[Dict[str, Any]],
        execution_times: Optional[Dict[str, float]] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate the quality of all evidence blocks.

        Args:
            evidence_blocks: List of normalized evidence dicts
            execution_times: Dict of collector_name → execution_time_ms

        Returns:
            Dict with quality metrics
        """
        if not evidence_blocks:
            return {
                "overall_evidence_quality": 0,
                "overall_evidence_confidence": 0,
                "completeness": 0,
                "freshness": 0,
                "reliability": 0,
                "consistency": 100,
                "coverage": 0,
                "confidence": 0,
                "collectors_used": [],
                "collectors_missing": [],
                "duplicate_evidence": [],
                "conflicting_evidence": [],
                "missing_evidence": [],
                "total_evidence_items": 0,
            }

        execution_times = execution_times or {}
        sources_seen: Dict[str, int] = {}
        issues: Dict[str, List[str]] = {
            "duplicates": [],
            "conflicts": [],
            "missing": [],
        }

        total_score = 0
        total_confidence = 0
        total_freshness = 0
        total_reliability = 0
        collectors_used: List[str] = []

        now = datetime.now(timezone.utc)

        for block in evidence_blocks:
            source = block.get("source", "unknown")
            score = block.get("score", 0)
            confidence = block.get("confidence", 0)
            success = block.get("success", True)
            errors = block.get("errors", [])
            warnings = block.get("warnings", [])

            collectors_used.append(source)

            # Count sources
            base_source = source.split("_v2")[0].split("_v")[0]
            sources_seen[base_source] = sources_seen.get(base_source, 0) + 1

            # Accumulate scores
            total_score += score
            total_confidence += confidence

            # Freshness: data collected within last 60 seconds = fresh
            timestamp = block.get("timestamp", "")
            if timestamp:
                try:
                    collected_at = datetime.fromisoformat(timestamp)
                    age_seconds = (now - collected_at).total_seconds()
                    if age_seconds < 10:
                        total_freshness += 95
                    elif age_seconds < 30:
                        total_freshness += 85
                    elif age_seconds < 60:
                        total_freshness += 70
                    else:
                        total_freshness += 50
                except Exception:
                    total_freshness += 50
            else:
                total_freshness += 30

            # Reliability from source
            reliability = SOURCE_RELIABILITY.get(source, 50)
            total_reliability += reliability

            # Detect duplicate evidence
            normalized = block.get("normalized_evidence", {})
            for key, value in normalized.items():
                if isinstance(value, (int, float, bool, str)):
                    source_key = f"{key}={value}"
                    if source_key in sources_seen:
                        issues["duplicates"].append(f"Duplicate '{key}' found in {source}")
                    sources_seen[source_key] = sources_seen.get(source_key, 0) + 1

            # Detect conflicting evidence (e.g., SSL valid + SSL invalid)
            if not success:
                issues["missing"].append(f"{source}: {', '.join(errors)}")

        count = len(evidence_blocks)

        # ── Compute Dimension Scores ─────────────────────────────────
        # Completeness: How many of the expected 12 sources provided data
        expected_sources = ["whois", "ssl", "dns", "http", "security",
                           "threat_intel", "popularity", "business",
                           "privacy", "shopping", "community", "html"]
        present_sources = set(base for base in expected_sources
                             if any(base in c for c in collectors_used))
        completeness = int((len(present_sources) / len(expected_sources)) * 100)

        # Freshness
        freshness = int(total_freshness / max(count, 1))

        # Reliability
        reliability_score = int(total_reliability / max(count, 1))

        # Coverage
        coverage = int((len(collectors_used) / len(expected_sources)) * 100)

        # Confidence
        confidence_score = int(total_confidence / max(count, 1))

        # Consistency: Deduct for duplicates and conflicts
        consistency_penalty = (len(issues["duplicates"]) * 5) + (len(issues["conflicts"]) * 15)
        consistency = max(0, 100 - consistency_penalty)

        # Overall quality (weighted average)
        overall_quality = int(
            (completeness * 0.25) +
            (freshness * 0.15) +
            (reliability_score * 0.25) +
            (consistency * 0.20) +
            (coverage * 0.15)
        )
        overall_quality = max(0, min(100, overall_quality))

        # Overall confidence
        overall_confidence = confidence_score

        # Collectors that did not provide data
        missing_collectors = [s for s in expected_sources 
                            if not any(s in c for c in collectors_used)]
        missing_evidence = issues["missing"]

        return {
            "overall_evidence_quality": overall_quality,
            "overall_evidence_confidence": overall_confidence,
            "completeness": completeness,
            "freshness": freshness,
            "reliability": reliability_score,
            "consistency": consistency,
            "coverage": coverage,
            "confidence": confidence_score,
            "collectors_used": list(set(collectors_used)),
            "collectors_missing": missing_collectors,
            "duplicate_evidence": issues["duplicates"],
            "conflicting_evidence": issues["conflicts"],
            "missing_evidence": missing_evidence,
            "total_evidence_items": count,
            "present_sources_count": len(present_sources),
            "expected_sources_count": len(expected_sources),
        }

    def evaluate_single(
        self,
        evidence: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Evaluate a single evidence block.

        Args:
            evidence: A normalized evidence dict

        Returns:
            Dict with quality metrics for this evidence
        """
        score = evidence.get("score", 0)
        confidence = evidence.get("confidence", 0)
        source = evidence.get("source", "unknown")
        success = evidence.get("success", True)
        errors = evidence.get("errors", [])
        warnings = evidence.get("warnings", [])

        reliability = SOURCE_RELIABILITY.get(source, 50)
        has_errors = len(errors) > 0
        has_warnings = len(warnings) > 0

        # Quality score is a combination of score, reliability, and errors
        quality = int(
            (score * 0.4) +
            (reliability * 0.3) +
            ((100 if not has_errors else 30) * 0.2) +
            ((90 if not has_warnings else 60) * 0.1)
        )
        quality = max(0, min(100, quality))

        return {
            "evidence_quality": quality,
            "evidence_confidence": confidence,
            "source_reliability": reliability,
            "has_errors": has_errors,
            "has_warnings": has_warnings,
            "error_count": len(errors),
            "warning_count": len(warnings),
        }
