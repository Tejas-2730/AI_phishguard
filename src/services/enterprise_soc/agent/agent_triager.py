"""
PhishGuard AI – Autonomous SOC Agent Triager
==============================================
Phase 12.1: Rule-based triage engine that evaluates SOC events
and produces AgentDecisions with priority, confidence, reasoning,
and recommended actions.

Rules are purely rule-based (no LLM). LLM integration comes in Phase 12.2.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.agent_config import (
    RISK_CRITICAL_THRESHOLD,
    RISK_HIGH_THRESHOLD,
    RISK_MEDIUM_THRESHOLD,
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_LOW,
    IOC_SEVERITY_RISK_MAP,
    ALERT_PRIORITY_RISK_MAP,
)
from src.services.enterprise_soc.agent.agent_models import (
    AgentAction,
    AgentDecision,
    AgentPriority,
)

logger = logging.getLogger(__name__)


class AgentTriager:
    """
    Agent Triager — evaluates SOC events and produces AgentDecisions.

    Input:  SOC Event (from EventBus)
    Output: AgentDecision with priority, risk_score, confidence,
            reasoning, and recommended_action.

    All rules are deterministic. No LLM calls.
    """

    def __init__(self) -> None:
        logger.info("AgentTriager initialized (rule-based)")

    def evaluate(
        self,
        event_type: str,
        event_data: Dict[str, Any],
        event_id: str = "",
    ) -> AgentDecision:
        """
        Evaluate a SOC event and produce an AgentDecision.

        Args:
            event_type: The EventType value (e.g., "ioc.created")
            event_data: The event's data payload
            event_id:   The event's unique identifier

        Returns:
            AgentDecision with evidence, reasoning, and confidence.
        """
        risk_score = self._calculate_risk_score(event_type, event_data)
        priority = self._determine_priority(risk_score)
        action = self._determine_action(priority)
        confidence = self._calculate_confidence(risk_score, event_type, event_data)
        reasoning = self._build_reasoning(event_type, event_data, risk_score, priority)
        evidence = self._extract_evidence(event_type, event_data)

        decision = AgentDecision(
            event_id=event_id,
            event_type=event_type,
            priority=priority,
            risk_score=risk_score,
            confidence=confidence,
            reasoning=reasoning,
            recommended_action=action,
            evidence=evidence,
        )

        logger.debug(
            "Triage result: event=%s risk=%.1f priority=%s action=%s confidence=%.2f",
            event_id[:8] if event_id else "N/A",
            risk_score,
            priority.value,
            action.value,
            confidence,
        )

        return decision

    # ── Risk Score Calculation ─────────────────────────────────────

    def _calculate_risk_score(
        self, event_type: str, data: Dict[str, Any]
    ) -> float:
        """Calculate a numerical risk score (0-100) from event data.

        Uses the maximum signal as the baseline, then boosts the score
        when multiple high signals confirm the same conclusion.
        This ensures that a single critical signal yields a critical risk score.
        """
        score = 0.0
        signals: List[float] = []

        if "ioc.created" in event_type or "ioc_created" in event_type:
            signals = self._evaluate_ioc_event(data)
        elif "alert.generated" in event_type or "alert_generated" in event_type:
            signals = self._evaluate_alert_event(data)
        elif "case.created" in event_type or "case_created" in event_type:
            signals = self._evaluate_case_event(data)
        elif "scan.processed" in event_type or "scan_processed" in event_type:
            signals = self._evaluate_scan_event(data)

        if signals:
            # Use the maximum signal as the baseline score
            # This ensures a single critical signal (severity=critical = 95)
            # produces a risk score >= 90 for CRITICAL priority.
            score = max(signals)

            # Boost for multiple confirming high signals
            high_signals = [s for s in signals if s >= RISK_HIGH_THRESHOLD]
            if len(high_signals) >= 2:
                # Additional confirming signals boost the score
                boost = min(15.0, 5.0 * (len(high_signals) - 1))
                score = min(100.0, score + boost)

        return max(0.0, min(100.0, score))

    def _evaluate_ioc_event(self, data: Dict[str, Any]) -> List[float]:
        """Evaluate risk from an IOC event."""
        signals: List[float] = []

        # Severity-based risk
        severity = (data.get("severity") or data.get("ioc_severity") or "medium").lower()
        signals.append(IOC_SEVERITY_RISK_MAP.get(severity, 50.0))

        # Confidence-based adjustment
        confidence = data.get("confidence", 0.5)
        signals.append(confidence * 80.0)

        # IOC type risk (malicious types score higher)
        ioc_type = (data.get("ioc_type") or "").lower()
        type_risk_map = {
            "sha256": 70.0, "sha1": 70.0, "md5": 65.0,
            "url": 60.0, "domain": 25.0, "ipv4": 30.0,
            "email": 60.0, "wallet": 75.0, "certificate": 65.0,
        }
        signals.append(type_risk_map.get(ioc_type, 20.0))

        return signals

    def _evaluate_alert_event(self, data: Dict[str, Any]) -> List[float]:
        """Evaluate risk from an alert event."""
        signals: List[float] = []

        # Priority-based risk
        priority = (data.get("priority") or data.get("alert_priority") or "medium").lower()
        signals.append(ALERT_PRIORITY_RISK_MAP.get(priority, 50.0))

        # Severity-based risk
        severity = (data.get("severity") or data.get("alert_severity") or "warning").lower()
        severity_map = {
            "critical": 95.0, "major": 80.0, "warning": 55.0, "minor": 40.0, "info": 20.0,
        }
        signals.append(severity_map.get(severity, 50.0))

        # Confidence
        confidence = data.get("confidence", 0.5)
        signals.append(confidence * 75.0)

        # Alert source risk
        source = (data.get("source") or data.get("alert_source") or "").lower()
        source_risk_map = {
            "ioc_match": 70.0, "threat_hunt": 65.0, "risk_threshold": 80.0,
            "infrastructure_reuse": 60.0, "campaign_discovery": 75.0,
            "actor_confidence": 70.0, "reputation_change": 55.0,
        }
        signals.append(source_risk_map.get(source, 20.0))

        return signals

    def _evaluate_case_event(self, data: Dict[str, Any]) -> List[float]:
        """Evaluate risk from a case event."""
        signals: List[float] = []

        # Case priority
        priority = (data.get("priority") or data.get("case_priority") or "medium").lower()
        signals.append(ALERT_PRIORITY_RISK_MAP.get(priority, 50.0))

        # Number of linked entities increases risk
        ioc_count = data.get("ioc_count", 0)
        domain_count = data.get("domain_count", 0)
        signals.append(min(80.0, (ioc_count + domain_count) * 10.0))

        return signals

    def _evaluate_scan_event(self, data: Dict[str, Any]) -> List[float]:
        """Evaluate risk from a scan event."""
        signals: List[float] = []

        # Verdict-based risk
        verdict = (data.get("verdict") or "").lower()
        verdict_map = {
            "malicious": 85.0, "suspicious": 65.0, "unknown": 40.0, "safe": 10.0,
        }
        signals.append(verdict_map.get(verdict, 40.0))

        # Risk score from scan
        risk_score = data.get("risk_score", 0.0)
        if isinstance(risk_score, (int, float)):
            signals.append(float(risk_score))

        # IOC match count boosts risk
        ioc_matches = data.get("ioc_matches") or data.get("match_count", 0)
        if isinstance(ioc_matches, (int, float)):
            signals.append(min(80.0, float(ioc_matches) * 15.0))

        return signals

    # ── Priority Determination ─────────────────────────────────────

    def _determine_priority(self, risk_score: float) -> AgentPriority:
        """Map risk score to priority level."""
        if risk_score >= RISK_CRITICAL_THRESHOLD:
            return AgentPriority.CRITICAL
        elif risk_score >= RISK_HIGH_THRESHOLD:
            return AgentPriority.HIGH
        elif risk_score >= RISK_MEDIUM_THRESHOLD:
            return AgentPriority.MEDIUM
        return AgentPriority.LOW

    # ── Action Determination ───────────────────────────────────────

    def _determine_action(self, priority: AgentPriority) -> AgentAction:
        """Map priority to recommended action."""
        action_map = {
            AgentPriority.CRITICAL: AgentAction.AUTO_INVESTIGATE,
            AgentPriority.HIGH: AgentAction.CREATE_INVESTIGATION,
            AgentPriority.MEDIUM: AgentAction.MONITOR,
            AgentPriority.LOW: AgentAction.LOG_ONLY,
        }
        return action_map.get(priority, AgentAction.LOG_ONLY)

    # ── Confidence Calculation ─────────────────────────────────────

    def _calculate_confidence(
        self, risk_score: float, event_type: str, data: Dict[str, Any]
    ) -> float:
        """Calculate confidence in the decision."""
        # Base confidence from risk score extremity
        if risk_score >= RISK_CRITICAL_THRESHOLD:
            base = CONFIDENCE_HIGH
        elif risk_score >= RISK_HIGH_THRESHOLD:
            base = CONFIDENCE_MEDIUM
        elif risk_score >= RISK_MEDIUM_THRESHOLD:
            base = CONFIDENCE_LOW
        else:
            base = 0.3

        # Boost confidence when explicit confidence values exist in data
        data_confidence = data.get("confidence", 0.5)
        if isinstance(data_confidence, (int, float)):
            base = (base + data_confidence) / 2.0

        # IOC severity specific confidence boost
        severity = (data.get("severity") or "").lower()
        if severity in ("critical", "high"):
            base = min(1.0, base + 0.1)

        return max(0.1, min(1.0, base))

    # ── Reasoning Builder ──────────────────────────────────────────

    def _build_reasoning(
        self,
        event_type: str,
        data: Dict[str, Any],
        risk_score: float,
        priority: AgentPriority,
    ) -> str:
        """Build human-readable reasoning for the decision."""
        parts: List[str] = []

        # Event context
        pretty_type = event_type.replace(".", " ").replace("_", " ").title()
        parts.append(f"Agent evaluated {pretty_type} event.")

        # Key risk factors
        risk_factors = self._extract_risk_factors(event_type, data)
        if risk_factors:
            parts.append(f"Risk factors: {'; '.join(risk_factors)}.")

        # Priority explanation
        parts.append(
            f"Calculated risk score: {risk_score:.1f}/100 → "
            f"Priority: {priority.value.upper()}."
        )

        # Action recommendation
        action = self._determine_action(priority)
        action_desc = {
            AgentAction.AUTO_INVESTIGATE: "Automatic investigation initiated — immediate analyst attention required.",
            AgentAction.CREATE_INVESTIGATION: "Investigation case should be created for further analysis.",
            AgentAction.MONITOR: "Event flagged for monitoring — no immediate action needed.",
            AgentAction.LOG_ONLY: "Low-risk event logged for record-keeping.",
            AgentAction.ESCALATE: "Event escalated for senior analyst review.",
        }
        parts.append(action_desc.get(action, "No action recommended."))

        return " ".join(parts)

    def _extract_risk_factors(
        self, event_type: str, data: Dict[str, Any]
    ) -> List[str]:
        """Extract key risk factors from event data."""
        factors: List[str] = []

        if "ioc" in event_type:
            severity = data.get("severity", "")
            if severity:
                factors.append(f"IOC severity: {severity}")
            ioc_type = data.get("ioc_type", "")
            if ioc_type:
                factors.append(f"IOC type: {ioc_type}")

        if "alert" in event_type:
            priority = data.get("priority", "")
            if priority:
                factors.append(f"Alert priority: {priority}")
            source = data.get("source", "")
            if source:
                factors.append(f"Alert source: {source}")

        if "scan" in event_type:
            verdict = data.get("verdict", "")
            if verdict:
                factors.append(f"Scan verdict: {verdict}")
            risk = data.get("risk_score", 0)
            if risk:
                factors.append(f"Risk score: {risk}")

        confidence = data.get("confidence", 0)
        if isinstance(confidence, (int, float)) and confidence > 0.7:
            factors.append(f"High confidence data: {confidence:.2f}")

        return factors

    # ── Evidence Extraction ────────────────────────────────────────

    def _extract_evidence(
        self, event_type: str, data: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Extract structured evidence from the event for auditability."""
        evidence: List[Dict[str, Any]] = []

        # Always include event metadata
        evidence.append({
            "type": "event_context",
            "event_type": event_type,
            "data_keys": list(data.keys()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        # IOC-specific evidence
        if "ioc" in event_type and "value" in data:
            evidence.append({
                "type": "ioc_value",
                "ioc_type": data.get("ioc_type", ""),
                "value": data.get("value", ""),
                "severity": data.get("severity", ""),
            })

        # Alert-specific evidence
        if "alert" in event_type:
            evidence.append({
                "type": "alert_details",
                "title": data.get("title", ""),
                "priority": data.get("priority", ""),
                "domain": data.get("domain", ""),
            })

        # Scan-specific evidence
        if "scan" in event_type:
            evidence.append({
                "type": "scan_details",
                "domain": data.get("domain", ""),
                "verdict": data.get("verdict", ""),
                "risk_score": data.get("risk_score", 0),
            })

        return evidence
