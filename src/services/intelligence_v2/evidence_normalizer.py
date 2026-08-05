"""
PhishGuard – Evidence Normalization Engine
============================================
Standardizes evidence output from all intelligence collectors.

Every collector must return:
  score, confidence, raw_evidence, normalized_evidence, reason,
  timestamp, source, quality, errors, warnings

This engine ensures consistent structure across all V2 modules.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class EvidenceNormalizer:
    """
    Normalizes evidence from all collectors into a standard structure.

    Also merges evidence from V1 (backward compatible) and V2 collectors
    into a unified output that the TrustEngine can consume.
    """

    @staticmethod
    def normalize(
        collector_name: str,
        score: int,
        confidence: int,
        raw_evidence: Optional[Dict[str, Any]] = None,
        normalized_evidence: Optional[Dict[str, Any]] = None,
        reason: str = "",
        errors: Optional[List[str]] = None,
        warnings: Optional[List[str]] = None,
        quality: Optional[int] = None,
        execution_time_ms: Optional[float] = None,
        success: bool = True,
    ) -> Dict[str, Any]:
        """
        Create a standardized evidence block.

        Args:
            collector_name: Name of the collector (e.g., "whois_v2")
            score: Quality score (0-100)
            confidence: Confidence score (0-100)
            raw_evidence: Raw, unprocessed data from the collector
            normalized_evidence: Structured, normalized evidence
            reason: Human-readable reason for the score
            errors: List of errors encountered
            warnings: List of warnings
            quality: Evidence quality score (defaults to score)
            execution_time_ms: Time taken to collect
            success: Whether collection was successful

        Returns:
            Standardized evidence dict
        """
        quality = quality if quality is not None else score

        return {
            "source": collector_name,
            "score": max(0, min(100, score)),
            "confidence": max(0, min(100, confidence)),
            "quality": max(0, min(100, quality)),
            "success": success,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "execution_time_ms": execution_time_ms or 0.0,
            "raw_evidence": raw_evidence or {},
            "normalized_evidence": normalized_evidence or {},
            "errors": errors or [],
            "warnings": warnings or [],
        }

    @staticmethod
    def merge_v1_v2(
        v1_data: Dict[str, Any],
        v2_data: Dict[str, Any],
        v2_fields: List[str],
    ) -> Dict[str, Any]:
        """
        Merge V1 (backward compatible) data with V2 enhanced data.

        V1 fields take priority for backward compatibility.
        V2 fields are added as extensions.

        Args:
            v1_data: Original V1 collector output
            v2_data: V2 enhanced collector output
            v2_fields: List of V2-specific field names to merge

        Returns:
            Merged dict with all V1 fields + V2 enhancements
        """
        merged = dict(v1_data)
        for field in v2_fields:
            if field in v2_data and field not in merged:
                merged[field] = v2_data[field]
        return merged

    @staticmethod
    def compute_overall_quality(
        evidence_blocks: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Compute overall evidence quality from multiple evidence blocks.

        Args:
            evidence_blocks: List of normalized evidence dicts

        Returns:
            Dict with overall quality metrics
        """
        if not evidence_blocks:
            return {
                "overall_quality": 0,
                "overall_confidence": 0,
                "collectors_count": 0,
                "successful_collectors": 0,
                "failed_collectors": 0,
                "avg_score": 0,
                "avg_confidence": 0,
            }

        total_score = sum(e.get("score", 0) for e in evidence_blocks)
        total_confidence = sum(e.get("confidence", 0) for e in evidence_blocks)
        successful = sum(1 for e in evidence_blocks if e.get("success", True))
        count = len(evidence_blocks)

        return {
            "overall_quality": int(total_score / max(count, 1)),
            "overall_confidence": int(total_confidence / max(count, 1)),
            "collectors_count": count,
            "successful_collectors": successful,
            "failed_collectors": count - successful,
            "avg_score": round(total_score / max(count, 1), 1),
            "avg_confidence": round(total_confidence / max(count, 1), 1),
        }
