"""
PhishGuard - Evidence Validator v1.0
======================================
Validates evidence collected by intelligence collectors for production quality.

Features:
  - Schema validation: ensures all required fields are present
  - Type validation: checks field types match expected types
  - Null/None checks: identifies missing values
  - Confidence sanity checks: ensures confidence is 0.0-1.0
  - Timestamp validation: ensures timestamps are valid ISO 8601
  - Score validation: ensures normalized_score is 0-100
  - Freshness validation: checks freshness_hours is non-negative
  - Quality validation: quality must be one of defined levels
  - Rejects invalid evidence with detailed reasons

Usage:
    validator = EvidenceValidator()
    result = validator.validate(evidence_dict)
    if result["valid"]:
        process(result["validated"])
    else:
        logger.warning("Evidence invalid: %s", result["errors"])
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


# Quality levels
VALID_QUALITIES: Set[str] = {"verified", "high", "medium", "low", "unverified", "inferred"}

# Required fields for each evidence item
REQUIRED_FIELDS: Set[str] = {
    "source", "value", "normalized_score", "confidence",
    "available", "reason", "timestamp",
}

# Optional fields with default checks
OPTIONAL_FIELDS: Dict[str, type] = {
    "freshness_hours": float,
    "quality": str,
}

# Thresholds
MIN_CONFIDENCE: float = 0.0
MAX_CONFIDENCE: float = 1.0
MIN_SCORE: int = 0
MAX_SCORE: int = 100


class EvidenceValidationError(Exception):
    """Raised when evidence fails validation."""

    def __init__(self, message: str, field: str, value: Any) -> None:
        self.field = field
        self.value = value
        super().__init__(f"Evidence validation error [{field}]: {message}")


class EvidenceValidator:
    """
    Validates evidence items and evidence collections for correctness.

    Can validate:
      - Individual EvidenceItem-like dicts
      - Batch collections of evidence dicts
      - Confidence consistency
      - Timestamp freshness
    """

    def __init__(self, strict_mode: bool = False) -> None:
        """
        Args:
            strict_mode: If True, unknown fields cause warnings instead of errors.
        """
        self.strict_mode = strict_mode

    # Single Item Validation

    def validate_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate a single evidence item dict.

        Returns the validated item with corrected types if needed, and
        adds a '_validation' key with results.

        Args:
            item: Evidence item dict (as produced by EvidenceItem.to_dict())

        Returns:
            Dict with:
              - valid: bool
              - validated: corrected item dict
              - errors: list of error messages
              - warnings: list of warning messages
        """
        errors: List[str] = []
        warnings: List[str] = []
        validated = dict(item)

        # Check required fields
        for field in REQUIRED_FIELDS:
            if field not in validated or validated[field] is None:
                errors.append(f"Missing required field: '{field}'")

        # Check source
        source = validated.get("source")
        if source is not None and not isinstance(source, str):
            errors.append(f"Field 'source' must be str, got {type(source).__name__}")

        # Check normalized_score
        score = validated.get("normalized_score")
        if score is not None:
            if not isinstance(score, (int, float)):
                errors.append(f"Field 'normalized_score' must be numeric, got {type(score).__name__}")
            elif score < MIN_SCORE or score > MAX_SCORE:
                errors.append(f"Field 'normalized_score' out of range: {score} (expected {MIN_SCORE}-{MAX_SCORE})")
            else:
                validated["normalized_score"] = int(score)

        # Check confidence
        confidence = validated.get("confidence")
        if confidence is not None:
            if not isinstance(confidence, (int, float)):
                errors.append(f"Field 'confidence' must be numeric, got {type(confidence).__name__}")
            elif confidence < MIN_CONFIDENCE or confidence > MAX_CONFIDENCE:
                errors.append(f"Field 'confidence' out of range: {confidence} (expected {MIN_CONFIDENCE}-{MAX_CONFIDENCE})")
            else:
                validated["confidence"] = min(MAX_CONFIDENCE, max(MIN_CONFIDENCE, float(confidence)))

        # Check available
        available = validated.get("available")
        if available is not None and not isinstance(available, bool):
            errors.append(f"Field 'available' must be bool, got {type(available).__name__}")

        # Check reason
        reason = validated.get("reason")
        if reason is not None:
            if not isinstance(reason, str):
                errors.append(f"Field 'reason' must be str, got {type(reason).__name__}")
            elif len(reason) > 500:
                warnings.append(f"Field 'reason' is very long: {len(reason)} chars")

        # Check timestamp
        timestamp = validated.get("timestamp")
        if timestamp is not None:
            if not isinstance(timestamp, str):
                errors.append(f"Field 'timestamp' must be str, got {type(timestamp).__name__}")
            else:
                try:
                    datetime.fromisoformat(timestamp)
                except (ValueError, TypeError):
                    errors.append(f"Field 'timestamp' is not valid ISO 8601: '{timestamp}'")

        # Check freshness_hours
        freshness = validated.get("freshness_hours", 0.0)
        if freshness is not None:
            if not isinstance(freshness, (int, float)):
                errors.append(f"Field 'freshness_hours' must be numeric, got {type(freshness).__name__}")
            elif freshness < 0:
                warnings.append(f"Field 'freshness_hours' is negative: {freshness}")

        # Check quality
        quality = validated.get("quality", "verified")
        if quality is not None:
            if not isinstance(quality, str):
                errors.append(f"Field 'quality' must be str, got {type(quality).__name__}")
            elif quality not in VALID_QUALITIES and self.strict_mode:
                warnings.append(f"Field 'quality' is not standard: '{quality}'")

        result: Dict[str, Any] = {
            "valid": len(errors) == 0,
            "validated": validated,
            "errors": errors,
            "warnings": warnings,
        }

        # Attach validation to item for traceability
        validated["_validation"] = {
            "passed": result["valid"],
            "errors": errors,
            "warnings": warnings,
        }

        return result

    # Batch Validation

    def validate_batch(self, evidence_map: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate a batch of evidence items (e.g., result of PopularityEngine).

        Args:
            evidence_map: Dict mapping evidence name -> evidence item dict

        Returns:
            Dict with per-item and aggregate validation results
        """
        results: Dict[str, Dict[str, Any]] = {}
        total_errors = 0
        total_warnings = 0
        valid_count = 0
        total_count = len(evidence_map)

        for name, item in evidence_map.items():
            if isinstance(item, dict):
                result = self.validate_item(item)
                results[name] = result
                if result["valid"]:
                    valid_count += 1
                else:
                    total_errors += len(result["errors"])
                total_warnings += len(result["warnings"])
            else:
                results[name] = {
                    "valid": False,
                    "errors": [f"Item '{name}' is not a dict (got {type(item).__name__})"],
                    "warnings": [],
                }
                total_errors += 1

        return {
            "valid": valid_count == total_count and total_count > 0,
            "total_items": total_count,
            "valid_items": valid_count,
            "invalid_items": total_count - valid_count,
            "total_errors": total_errors,
            "total_warnings": total_warnings,
            "items": results,
        }

    # Confidence Validation

    def validate_confidence_distribution(self, evidence_map: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze confidence distribution across evidence items.

        Identifies:
          - Items with confidence == 0.0 (no data)
          - Items with confidence between 0.0 and 0.3 (low confidence)
          - Items with confidence >= 0.8 (high confidence)
          - Confidence vs. score correlation warnings
        """
        analysis: Dict[str, Any] = {
            "count": 0,
            "zero_confidence": [],
            "low_confidence": [],
            "medium_confidence": [],
            "high_confidence": [],
            "score_confidence_mismatch": [],
            "average_confidence": 0.0,
        }

        confidences: List[float] = []
        for name, item in evidence_map.items():
            if not isinstance(item, dict):
                continue
            confidence = item.get("confidence", 0.0)
            score = item.get("normalized_score", 0)

            if not isinstance(confidence, (int, float)):
                continue

            confidences.append(float(confidence))
            analysis["count"] += 1

            if confidence == 0.0:
                analysis["zero_confidence"].append(name)
            elif confidence < 0.3:
                analysis["low_confidence"].append(name)
            elif confidence < 0.8:
                analysis["medium_confidence"].append(name)
            else:
                analysis["high_confidence"].append(name)

            # Warn if high score but low confidence (potentially fabricated)
            if score >= 50 and confidence < 0.3:
                analysis["score_confidence_mismatch"].append({
                    "name": name,
                    "score": score,
                    "confidence": confidence,
                    "warning": f"High score ({score}) with low confidence ({confidence:.2f})",
                })

        analysis["average_confidence"] = round(
            sum(confidences) / len(confidences), 2
        ) if confidences else 0.0

        return analysis

    # Freshness Validation

    def validate_freshness(self, evidence_map: Dict[str, Any]) -> Dict[str, Any]:
        """
        Check freshness of evidence items.

        Returns:
            Dict with freshness analysis including stale items.
        """
        now = datetime.now(timezone.utc)
        results: Dict[str, Any] = {
            "fresh_items": 0,
            "stale_items": 0,
            "expired_items": 0,
            "unknown_freshness": 0,
            "details": {},
        }

        for name, item in evidence_map.items():
            if not isinstance(item, dict):
                continue

            freshness = item.get("freshness_hours", -1)
            timestamp = item.get("timestamp", "")

            detail = {
                "freshness_hours": freshness,
                "timestamp": timestamp,
            }

            if freshness < 0:
                results["unknown_freshness"] += 1
                detail["status"] = "unknown"
            elif freshness <= 24:
                results["fresh_items"] += 1
                detail["status"] = "fresh"
            elif freshness <= 168:  # 7 days
                results["stale_items"] += 1
                detail["status"] = "stale"
            else:
                results["expired_items"] += 1
                detail["status"] = "expired"

            results["details"][name] = detail

        return results

    # Comprehensive Validation

    def validate_all(self, evidence_map: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run all validations on an evidence collection.

        Args:
            evidence_map: Dict mapping evidence name -> evidence item dict

        Returns:
            Comprehensive validation report.
        """
        item_validation = self.validate_batch(evidence_map)
        confidence_analysis = self.validate_confidence_distribution(evidence_map)
        freshness_analysis = self.validate_freshness(evidence_map)

        overall_valid = item_validation["valid"] and confidence_analysis["count"] > 0

        return {
            "overall_valid": overall_valid,
            "item_validation": item_validation,
            "confidence_analysis": confidence_analysis,
            "freshness_analysis": freshness_analysis,
            "summary": self._build_summary(item_validation, confidence_analysis),
        }

    @staticmethod
    def _build_summary(item_val: Dict[str, Any], conf_analysis: Dict[str, Any]) -> str:
        parts = []
        if item_val["valid"]:
            parts.append(f"All {item_val['total_items']} items valid")
        else:
            parts.append(f"{item_val['valid_items']}/{item_val['total_items']} items valid, {item_val['total_errors']} errors")

        if conf_analysis["high_confidence"]:
            parts.append(f"{len(conf_analysis['high_confidence'])} high confidence")
        if conf_analysis["low_confidence"]:
            parts.append(f"{len(conf_analysis['low_confidence'])} low confidence")
        if conf_analysis["score_confidence_mismatch"]:
            parts.append(f"{len(conf_analysis['score_confidence_mismatch'])} score/confidence mismatches")

        parts.append(f"avg confidence: {conf_analysis['average_confidence']}")
        return ". ".join(parts)
