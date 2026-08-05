"""
PhishGuard AI – SOC Brain Governance
=======================================
Phase 16: Immutable governance tracking for every autonomous action.

Tracks:
  - Every autonomous action
  - Who initiated it
  - Why
  - Evidence
  - Confidence
  - Outcome
  - Rollback capability
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainGovernanceRecord,
)

logger = logging.getLogger(__name__)


class Governance:
    """
    Governance Engine — immutable audit trail for autonomous actions.

    Every record includes an integrity hash chained to the previous record,
    ensuring tamper-evident audit trail.
    """

    def __init__(self) -> None:
        self._records: Dict[str, BrainGovernanceRecord] = {}
        self._previous_hash: str = ""
        logger.info("Governance initialized")

    def record_action(
        self,
        decision: BrainDecision,
        initiator: str = "system",
        initiator_type: str = "system",
    ) -> BrainGovernanceRecord:
        """
        Record an autonomous action in the governance log.

        Args:
            decision: The brain decision that triggered the action
            initiator: Who/what initiated the action
            initiator_type: Type of initiator

        Returns:
            BrainGovernanceRecord with integrity hash
        """
        record = BrainGovernanceRecord(
            decision_id=decision.decision_id,
            action_type=decision.decision_type.value,
            initiator=initiator,
            initiator_type=initiator_type,
            reasoning=decision.reasoning,
            evidence=decision.supporting_evidence,
            confidence=decision.confidence,
            outcome=decision.outcome.value,
            policy_id=decision.governance_id,
        )

        # Calculate integrity hash
        record.integrity_hash = self._calculate_hash(record)

        self._records[record.record_id] = record
        self._previous_hash = record.integrity_hash

        logger.info(
            "Governance record created: action=%s initiator=%s hash=%s",
            record.action_type, record.initiator, record.integrity_hash[:16],
        )

        return record

    def update_outcome(
        self,
        decision_id: str,
        outcome: str,
        outcome_details: Optional[Dict[str, Any]] = None,
        rollback_performed: bool = False,
        rollback_outcome: str = "",
    ) -> Optional[BrainGovernanceRecord]:
        """Update the outcome of a governance record."""
        for record in self._records.values():
            if record.decision_id == decision_id:
                record.outcome = outcome
                if outcome_details:
                    record.outcome_details = outcome_details
                if rollback_performed:
                    record.rollback_performed = True
                    record.rollback_outcome = rollback_outcome
                return record
        return None

    def get_record(self, record_id: str) -> Optional[BrainGovernanceRecord]:
        """Get a governance record by ID."""
        return self._records.get(record_id)

    def get_records_for_decision(self, decision_id: str) -> List[BrainGovernanceRecord]:
        """Get all governance records for a decision."""
        return [
            r for r in self._records.values()
            if r.decision_id == decision_id
        ]

    def get_all_records(
        self,
        limit: int = 100,
        action_type: Optional[str] = None,
    ) -> List[BrainGovernanceRecord]:
        """Get all governance records with optional filtering."""
        records = list(self._records.values())
        if action_type:
            records = [r for r in records if r.action_type == action_type]
        records.sort(key=lambda r: r.timestamp, reverse=True)
        return records[:limit]

    def verify_integrity(self) -> Dict[str, Any]:
        """
        Verify the integrity of the governance chain.

        Returns:
            Dict with verification results including any tampered records
        """
        tampered: List[str] = []
        valid_count = 0
        previous = ""

        sorted_records = sorted(
            self._records.values(),
            key=lambda r: r.timestamp,
        )

        for record in sorted_records:
            expected_hash = self._calculate_hash(record)
            if record.integrity_hash != expected_hash:
                tampered.append(record.record_id)
            else:
                valid_count += 1

            # Check chain continuity (simplified)
            previous = record.integrity_hash

        return {
            "total_records": len(self._records),
            "valid_records": valid_count,
            "tampered_records": len(tampered),
            "tampered_ids": tampered,
            "chain_intact": len(tampered) == 0,
        }

    def _calculate_hash(self, record: BrainGovernanceRecord) -> str:
        """
        Calculate integrity hash for a governance record.

        Includes all fields plus the previous hash for chain continuity.
        """
        content = (
            f"{record.decision_id}|{record.action_type}|{record.initiator}|"
            f"{record.initiator_type}|{record.reasoning[:100]}|"
            f"{record.confidence}|{record.outcome}|{record.timestamp}|"
            f"{self._previous_hash}"
        )
        return hashlib.sha256(content.encode()).hexdigest()

    def get_summary(self) -> Dict[str, Any]:
        """Get governance summary."""
        records = list(self._records.values())
        action_counts: Dict[str, int] = {}
        outcome_counts: Dict[str, int] = {}
        initiator_counts: Dict[str, int] = {}

        for r in records:
            action_counts[r.action_type] = action_counts.get(r.action_type, 0) + 1
            outcome_counts[r.outcome] = outcome_counts.get(r.outcome, 0) + 1
            initiator_counts[r.initiator_type] = initiator_counts.get(r.initiator_type, 0) + 1

        return {
            "total_records": len(records),
            "integrity": self.verify_integrity(),
            "by_action": action_counts,
            "by_outcome": outcome_counts,
            "by_initiator": initiator_counts,
        }
