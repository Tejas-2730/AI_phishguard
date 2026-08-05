"""
PhishGuard AI – Investigation Engine
======================================
Phase 12.2: Main orchestrator for the Autonomous Investigation Pipeline.

Transforms an AgentDecision into a complete InvestigationReport by:
  1. Collecting evidence from all SOC engines
  2. Reconstructing the attack path
  3. Analyzing root cause
  4. Creating a SOC case if risk_score >= 90
  5. Storing the investigation report

Pipeline: Detect → Triage → Investigate → Collect Evidence →
          Correlate → Analyze Root Cause → Reconstruct Attack Path →
          Create Case → Report
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.investigation.investigation_models import (
    AttackPathNode,
    EvidenceItem,
    InvestigationReport,
    InvestigationStatus,
    RiskLevel,
    RootCause,
    RootCauseType,
)
from src.services.enterprise_soc.agent.investigation.evidence_collector import (
    EvidenceCollector,
)
from src.services.enterprise_soc.agent.investigation.attack_path import (
    AttackPathReconstructor,
)
from src.services.enterprise_soc.agent.investigation.root_cause import (
    RootCauseAnalyzer,
)
from src.services.enterprise_soc.agent.investigation.investigation_memory import (
    InvestigationMemory,
)
from src.services.enterprise_soc.agent.agent_models import (
    AgentAction,
    AgentDecision,
    AgentPriority,
)

logger = logging.getLogger(__name__)


class InvestigationEngine:
    """
    Investigation Engine — main orchestrator for the investigation pipeline.

    Accepts an AgentDecision and produces a complete InvestigationReport
    with evidence, attack path, root cause, and (if critical) an auto-created case.

    The engine only recommends actions and creates cases — it never executes
    destructive operations.
    """

    def __init__(
        self,
        ioc_repo: Any = None,
        alert_engine: Any = None,
        timeline_engine: Any = None,
        graph_explorer: Any = None,
        hunting_engine: Any = None,
        case_engine: Any = None,
        global_threat_service: Any = None,
        memory: Optional[InvestigationMemory] = None,
    ) -> None:
        self._ioc_repo = ioc_repo
        self._alert_engine = alert_engine
        self._timeline_engine = timeline_engine
        self._graph_explorer = graph_explorer
        self._hunting_engine = hunting_engine
        self._case_engine = case_engine
        self._global_threat = global_threat_service
        self._memory = memory or InvestigationMemory()

        # Sub-engines
        self._evidence_collector = EvidenceCollector(
            ioc_repo=ioc_repo,
            alert_engine=alert_engine,
            timeline_engine=timeline_engine,
            graph_explorer=graph_explorer,
            hunting_engine=hunting_engine,
            global_threat_service=global_threat_service,
        )
        self._attack_path = AttackPathReconstructor(
            graph_explorer=graph_explorer,
            ioc_repo=ioc_repo,
        )
        self._root_cause = RootCauseAnalyzer()

        logger.info("InvestigationEngine initialized")

    # ══════════════════════════════════════════════════════════════
    #  MAIN INVESTIGATION PIPELINE
    # ══════════════════════════════════════════════════════════════

    def investigate(
        self,
        decision: AgentDecision,
        event_data: Optional[Dict[str, Any]] = None,
    ) -> InvestigationReport:
        """
        Execute the full investigation pipeline for an AgentDecision.

        Pipeline steps:
          1. Initialize investigation report
          2. Extract domain/IOC context from decision
          3. Collect evidence from all SOC engines
          4. Reconstruct attack path
          5. Analyze root cause
          6. Create SOC case if risk_score >= 90
          7. Store and return the report

        Args:
            decision: AgentDecision from the triage phase
            event_data: Optional raw event data for additional context

        Returns:
            Complete InvestigationReport
        """
        start_time = time.time()
        event_data = event_data or {}

        # Step 1: Extract context
        domain = self._extract_domain(decision, event_data)
        ioc_value = event_data.get("value", event_data.get("ioc_value", ""))
        ioc_type = event_data.get("ioc_type", "")

        # Step 2: Initialize report
        report = InvestigationReport(
            decision_id=decision.decision_id,
            event_id=decision.event_id,
            risk_level=self._risk_score_to_level(decision.risk_score),
            risk_score=decision.risk_score,
            confidence=decision.confidence,
            status=InvestigationStatus.IN_PROGRESS,
        )

        logger.info(
            "Starting investigation: event=%s domain=%s risk=%.1f",
            decision.event_id[:8], domain, decision.risk_score,
        )

        # Step 3: Collect evidence from all SOC engines
        evidence = self._evidence_collector.collect_all(
            domain=domain,
            ioc_value=ioc_value,
            ioc_type=ioc_type,
            alert_id=event_data.get("alert_id", ""),
            event_id=decision.event_id,
        )
        report.evidence = evidence
        report.investigation_depth = len(evidence)

        # Step 4: Reconstruct attack path
        attack_path = self._attack_path.reconstruct(
            domain=domain,
            ioc_value=ioc_value or domain,
            evidence=evidence,
        )
        report.attack_path = attack_path

        # Step 5: Analyze root cause
        root_cause = self._root_cause.analyze(
            domain=domain,
            ioc_value=ioc_value,
            ioc_type=ioc_type,
            evidence=evidence,
            risk_score=decision.risk_score,
            event_type=decision.event_type,
        )
        report.root_cause = root_cause

        # Step 6: Build summary
        report.summary = self._build_summary(
            decision, domain, evidence, attack_path, root_cause,
        )
        report.summary_short = self._build_short_summary(
            domain, root_cause, decision.risk_score,
        )

        # Step 7: Generate recommended actions
        report.recommended_actions = self._build_recommended_actions(
            decision, root_cause, evidence,
        )

        # Step 8: Extract related entities
        report.related_entities = self._extract_related_entities(evidence)

        # Step 9: Auto-create SOC case if CRITICAL
        if decision.risk_score >= 90 and self._case_engine:
            case_id = self._create_case(report, decision, domain)
            if case_id:
                report.case_id = case_id
                logger.info("Case auto-created for investigation %s: %s",
                            report.investigation_id[:8], case_id)

        # Step 10: Mark as completed
        elapsed = (time.time() - start_time) * 1000
        report.execution_time_ms = elapsed
        report.completed_at = datetime.now(timezone.utc).isoformat()
        report.status = InvestigationStatus.COMPLETED

        # Step 11: Store the report
        self._memory.store_investigation(report)

        logger.info(
            "Investigation completed: %s risk=%.1f evidence=%d path=%d cause=%s time=%.0fms",
            report.investigation_id[:8], report.risk_score,
            len(evidence), len(attack_path),
            root_cause.root_cause.value if root_cause else "none",
            elapsed,
        )

        return report

    # ══════════════════════════════════════════════════════════════
    #  CASE CREATION
    # ══════════════════════════════════════════════════════════════

    def _create_case(
        self,
        report: InvestigationReport,
        decision: AgentDecision,
        domain: str,
    ) -> Optional[str]:
        """Auto-create a SOC case for critical investigations."""
        try:
            from src.services.enterprise_soc.case_management import (
                CasePriority,
                CaseStatus,
            )

            root_cause_label = (
                report.root_cause.root_cause.value.replace("_", " ").title()
                if report.root_cause else "Investigation"
            )

            title = f"Auto-Investigation: {root_cause_label}"
            if domain:
                title += f" — {domain}"

            # Build description from investigation data
            description_parts = [
                f"## Automated Investigation Report",
                f"",
                f"**Risk Score:** {report.risk_score:.1f}/100",
                f"**Confidence:** {report.confidence:.1%}",
                f"**Root Cause:** {report.root_cause.root_cause.value if report.root_cause else 'Unknown'}",
                f"**Evidence Items:** {len(report.evidence)}",
                f"**Attack Path Length:** {len(report.attack_path)} nodes",
                f"",
                f"### Decision Reasoning",
                f"{decision.reasoning}",
                f"",
                f"### Root Cause Explanation",
                f"{report.root_cause.explanation if report.root_cause else 'Analysis completed'}",
                f"",
                f"### Recommended Actions",
            ]
            for action in report.recommended_actions:
                description_parts.append(f"- {action}")

            description = "\n".join(description_parts)

            # Determine priority from risk score
            if decision.risk_score >= 95:
                priority = CasePriority.CRITICAL
            elif decision.risk_score >= 90:
                priority = CasePriority.HIGH
            else:
                priority = CasePriority.MEDIUM

            case = self._case_engine.create_case(
                title=title,
                description=description,
                priority=priority,
                owner="soc_agent",
                tags=["auto_investigation", f"risk:{int(report.risk_score)}"],
            )

            return case.id

        except Exception as e:
            logger.warning("Failed to auto-create case: %s", e)
            return None

    # ══════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def _extract_domain(
        decision: AgentDecision, event_data: Dict[str, Any],
    ) -> str:
        """Extract the primary domain from decision and event data."""
        # Check event data first
        for key in ("domain", "target_domain", "value", "ioc_value"):
            val = event_data.get(key, "")
            if val:
                return val
        return ""

    @staticmethod
    def _risk_score_to_level(risk_score: float) -> RiskLevel:
        """Convert numerical risk score to RiskLevel enum."""
        if risk_score >= 90:
            return RiskLevel.CRITICAL
        elif risk_score >= 70:
            return RiskLevel.HIGH
        elif risk_score >= 40:
            return RiskLevel.MEDIUM
        elif risk_score >= 10:
            return RiskLevel.LOW
        return RiskLevel.INFO

    def _build_summary(
        self,
        decision: AgentDecision,
        domain: str,
        evidence: List[EvidenceItem],
        attack_path: List[AttackPathNode],
        root_cause: RootCause,
    ) -> str:
        """Build a comprehensive investigation summary."""
        parts: List[str] = []

        parts.append(f"## Investigation Summary")
        parts.append(f"")
        parts.append(f"**Event:** {decision.event_type} | "
                     f"**Domain:** {domain or 'N/A'} | "
                     f"**Risk Score:** {decision.risk_score:.1f}/100 | "
                     f"**Confidence:** {decision.confidence:.1%}")
        parts.append(f"")
        parts.append(f"### Triage Reasoning")
        parts.append(f"{decision.reasoning}")
        parts.append(f"")

        if root_cause and root_cause.root_cause != RootCauseType.UNKNOWN:
            parts.append(f"### Root Cause")
            parts.append(f"{root_cause.explanation}")
            parts.append(f"")

        if evidence:
            parts.append(f"### Evidence Collected ({len(evidence)} items)")
            sources = {}
            for ev in evidence:
                src = ev.source.value
                sources[src] = sources.get(src, 0) + 1
            for source, count in sorted(sources.items(), key=lambda x: -x[1]):
                parts.append(f"- **{source}**: {count} item(s)")
            parts.append(f"")

        if attack_path:
            path_summary = AttackPathReconstructor.summarize_attack_path(
                attack_path,
            )
            parts.append(f"### Attack Path")
            parts.append(f"{path_summary}")
            parts.append(f"")

        if root_cause and root_cause.indicators:
            parts.append(f"### Key Indicators")
            for indicator in root_cause.indicators:
                parts.append(f"- {indicator}")

        return "\n".join(parts)

    @staticmethod
    def _build_short_summary(
        domain: str, root_cause: Optional[RootCause], risk_score: float,
    ) -> str:
        """Build a one-line summary of the investigation."""
        if root_cause:
            cause_str = root_cause.root_cause.value.replace("_", " ")
            confidence_str = f", confidence: {root_cause.confidence:.0%}"
        else:
            cause_str = "unknown"
            confidence_str = ""
        domain_str = f" for {domain}" if domain else ""
        return (f"Investigation found {cause_str}{domain_str} "
                f"(risk: {risk_score:.0f}/100{confidence_str})")

    @staticmethod
    def _build_recommended_actions(
        decision: AgentDecision,
        root_cause: RootCause,
        evidence: List[EvidenceItem],
    ) -> List[str]:
        """Generate recommended actions based on investigation findings."""
        actions: List[str] = []

        if decision.risk_score >= 90:
            actions.append("IMMEDIATE: Escalate to senior SOC analyst for review")
            actions.append("URGENT: Block all associated domains and IPs at perimeter")
            actions.append("URGENT: Initiate incident response workflow")

        if decision.risk_score >= 70:
            actions.append("Investigate all related infrastructure and domains")
            actions.append("Review threat intelligence for related campaigns")

        if decision.risk_score >= 40:
            actions.append("Flag domain for continuous monitoring")

        # Root cause specific actions
        if root_cause:
            cause = root_cause.root_cause
            if cause == RootCauseType.PHISHING_CAMPAIGN:
                actions.append("Alert users about active phishing campaign")
                actions.append("Check for compromised credentials")
            elif cause == RootCauseType.BRAND_IMPERSONATION:
                actions.append("Notify brand protection team")
                actions.append("Request takedown of imposter domain")
            elif cause == RootCauseType.MALICIOUS_HOSTING:
                actions.append("Report abusive hosting to provider")
            elif cause == RootCauseType.MALWARE_INFRASTRUCTURE:
                actions.append("Scan network for related malware signatures")
                actions.append("Update endpoint detection rules")

        if not actions:
            actions.append("Log for record-keeping and reference")

        return actions

    @staticmethod
    def _extract_related_entities(
        evidence: List[EvidenceItem],
    ) -> List[Dict[str, Any]]:
        """Extract unique related entities from evidence."""
        entities: Dict[str, Dict[str, Any]] = {}

        for ev in evidence:
            if ev.evidence_type == "ioc_match":
                value = ev.data.get("value", "")
                ioc_type = ev.data.get("ioc_type", "")
                if value:
                    key = f"{ioc_type}:{value}"
                    if key not in entities:
                        entities[key] = {
                            "entity_type": ioc_type,
                            "entity_value": value,
                            "confidence": ev.confidence,
                            "source": ev.source.value,
                        }

        return list(entities.values())[:20]

    # ══════════════════════════════════════════════════════════════
    #  DELEGATED ACCESS
    # ══════════════════════════════════════════════════════════════

    def get_investigation(self, investigation_id: str) -> Optional[InvestigationReport]:
        """Get a stored investigation report."""
        return self._memory.get_investigation(investigation_id)

    def get_investigations(
        self,
        page: int = 1,
        page_size: int = 50,
        status: Optional[str] = None,
        min_risk: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Get paginated investigations."""
        return self._memory.get_investigations(
            page=page, page_size=page_size, status=status, min_risk=min_risk,
        )

    def get_attack_path_graph(
        self,
        investigation_id: str,
    ) -> Dict[str, Any]:
        """Get graph visualization for an investigation's attack path."""
        report = self._memory.get_investigation(investigation_id)
        if not report:
            return {"error": "Investigation not found", "nodes": [], "edges": []}

        # Extract domain from report
        domain = ""
        for entity in report.related_entities:
            if entity.get("entity_type") == "domain":
                domain = entity.get("entity_value", "")
                break

        # Rebuild graph view from attack path
        return self._attack_path.get_graph_view(
            domain=domain,
            depth=3,
        )

    def find_similar_incidents(
        self,
        domain: str = "",
        root_cause: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Find similar past incidents."""
        return self._memory.find_similar_incidents(
            domain=domain,
            root_cause=root_cause,
        )

    def close(self) -> None:
        """Clean up resources."""
        self._memory.close()
