"""
PhishGuard AI – Report Generator
==================================
Phase 13: Generates comprehensive analyst-quality reports in multiple formats.

Produces:
  - Executive Report: Business-level summary for management
  - SOC Analyst Report: Detailed technical report for SOC analysts
  - Technical Report: Deep technical details for engineering teams
  - Incident Timeline: Chronological timeline of events
  - Attack Narrative: Story of the attack
  - MITRE Mapping: MITRE ATT&CK framework mapping
  - Business Impact: Business impact assessment
  - Blast Radius: Scope of compromise
  - Confidence Report: Confidence explanation
  - Recommendation Report: Prioritized recommendations

Supports JSON, Markdown, and structured output formats.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AnalystReport,
    ReportFormat,
    AttackChain,
    BlastRadius,
    BusinessImpact,
    ConfidenceReport,
    Hypothesis,
    AttackNarrative,
)

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Report Generator — produces analyst-quality reports in multiple formats.

    All reports are built from the AnalystReport data structure.
    Formats: JSON, Markdown, Structured (dict).
    """

    def __init__(self) -> None:
        logger.info("ReportGenerator initialized")

    # ══════════════════════════════════════════════════════════════
    #  EXECUTIVE REPORT
    # ══════════════════════════════════════════════════════════════

    def generate_executive_report(
        self,
        report: AnalystReport,
        fmt: ReportFormat = ReportFormat.STRUCTURED,
    ) -> Any:
        """
        Generate an executive-level report for management.

        Includes: Summary, Timeline, Root Cause, Evidence, Threat Intel,
        MITRE Mapping, Risk Assessment, Business Impact, Recommendations,
        Next Actions, Confidence.
        """
        if fmt == ReportFormat.JSON:
            return self._executive_json(report)
        elif fmt == ReportFormat.MARKDOWN:
            return self._executive_markdown(report)
        return self._executive_structured(report)

    def _executive_structured(self, report: AnalystReport) -> Dict[str, Any]:
        """Generate structured executive report."""
        return {
            "report_type": "executive",
            "report_id": report.report_id,
            "incident_id": report.incident_id or report.investigation_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "executive_summary": report.executive_summary,
            "incident_summary": {
                "risk_score": report.risk_score,
                "risk_level": report.risk_level,
                "overall_confidence": report.overall_confidence,
                "root_cause": report.root_cause_summary,
                "attack_vector": self._get_attack_vector(report),
            },
            "timeline": self._get_timeline_summary(report),
            "threat_intelligence": self._get_threat_intel_summary(report),
            "mitre_mapping": self._get_mitre_summary(report),
            "business_impact": report.business_impact.to_dict() if report.business_impact else {},
            "blast_radius": report.blast_radius.to_dict() if report.blast_radius else {},
            "key_recommendations": [
                r for r in report.recommendations[:5]
            ],
            "next_actions": self._get_next_actions(report),
            "confidence": report.confidence_report.to_dict() if report.confidence_report else {},
            "llm_used": report.llm_used,
        }

    def _executive_json(self, report: AnalystReport) -> str:
        """Generate JSON executive report."""
        import json
        return json.dumps(self._executive_structured(report), indent=2, default=str)

    def _executive_markdown(self, report: AnalystReport) -> str:
        """Generate Markdown executive report."""
        lines = [
            f"# Executive Security Report",
            f"",
            f"**Incident ID:** {report.incident_id or report.investigation_id}",
            f"**Report ID:** {report.report_id}",
            f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
            f"**Risk Score:** {report.risk_score:.0f}/100 ({report.risk_level})",
            f"**Confidence:** {report.overall_confidence:.1%}",
            f"**LLM Enhanced:** {'Yes' if report.llm_used else 'No'}",
            f"",
            f"## Executive Summary",
            f"",
            f"{report.executive_summary}",
            f"",
            f"## Incident Summary",
            f"",
            f"- **Root Cause:** {report.root_cause_summary}",
            f"- **Attack Vector:** {self._get_attack_vector(report)}",
            f"- **Risk Level:** {report.risk_level}",
            f"",
        ]

        if report.business_impact:
            bi = report.business_impact
            lines.extend([
                f"## Business Impact",
                f"",
                f"- **Severity:** {bi.overall_severity.value}",
                f"- **Priority:** {bi.overall_priority}",
                f"- **Financial Impact:** ${bi.financial_impact['estimated_loss_low']:,} - ${bi.financial_impact['estimated_loss_high']:,}",
                f"- **Recovery Complexity:** {bi.recovery_complexity.value}",
                f"",
            ])

        if report.blast_radius:
            br = report.blast_radius
            lines.extend([
                f"## Blast Radius",
                f"",
                f"- **Exposure Score:** {br.exposure_score:.0f}/100",
                f"- **Affected Domains:** {len(br.affected_domains)}",
                f"- **Affected Identities:** {len(br.affected_identities)}",
                f"- **Total Affected Entities:** {br.total_affected}",
                f"",
            ])

        if report.recommendations:
            lines.extend([
                f"## Key Recommendations",
                f"",
            ])
            for i, rec in enumerate(report.recommendations[:5], 1):
                action = rec.get("action", rec.get("description", ""))
                priority = rec.get("priority", "medium")
                lines.append(f"{i}. **[{priority.upper()}]** {action}")
            lines.append(f"")

        lines.append(f"## Next Actions")
        lines.append(f"")
        for action in self._get_next_actions(report):
            lines.append(f"- {action}")

        return "\n".join(lines)

    # ══════════════════════════════════════════════════════════════
    #  SOC ANALYST REPORT
    # ══════════════════════════════════════════════════════════════

    def generate_analyst_report(
        self,
        report: AnalystReport,
        fmt: ReportFormat = ReportFormat.STRUCTURED,
    ) -> Any:
        """Generate a detailed SOC analyst report with all findings."""
        structured = {
            "report_type": "soc_analyst",
            "report_id": report.report_id,
            "investigation_id": report.investigation_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "analyst_notes": report.analyst_notes,
            "attack_chain": report.attack_chain.to_dict() if report.attack_chain else {},
            "hypotheses": [h.to_dict() for h in report.hypotheses],
            "blast_radius": report.blast_radius.to_dict() if report.blast_radius else {},
            "business_impact": report.business_impact.to_dict() if report.business_impact else {},
            "narrative": report.narrative.to_dict() if report.narrative else {},
            "confidence": report.confidence_report.to_dict() if report.confidence_report else {},
            "recommendations": report.recommendations,
            "risk_score": report.risk_score,
            "risk_level": report.risk_level,
        }

        if fmt == ReportFormat.JSON:
            import json
            return json.dumps(structured, indent=2, default=str)
        elif fmt == ReportFormat.MARKDOWN:
            return self._analyst_markdown(report)
        return structured

    def _analyst_markdown(self, report: AnalystReport) -> str:
        """Generate Markdown SOC analyst report."""
        lines = [
            f"# SOC Analyst Report",
            f"",
            f"**Investigation ID:** {report.investigation_id}",
            f"**Report ID:** {report.report_id}",
            f"**Risk Score:** {report.risk_score:.0f}/100 ({report.risk_level})",
            f"**Confidence:** {report.overall_confidence:.1%}",
            f"",
            f"## Analyst Notes",
            f"",
            f"{report.analyst_notes}",
            f"",
            f"## Attack Chain",
            f"",
        ]

        if report.attack_chain:
            for stage in report.attack_chain.stages:
                icon = "✓" if stage.is_observed else "→" if stage.is_inferred else "○"
                lines.append(f"- [{icon}] **{stage.stage_name}** (confidence: {stage.confidence:.0%})")
                if stage.evidence:
                    for ev in stage.evidence[:2]:
                        lines.append(f"  - Evidence: {ev}")

        lines.extend([
            f"",
            f"## Hypotheses Ranking",
            f"",
        ])
        for h in report.hypotheses:
            lines.append(f"- **{h.title}** — {h.confidence:.1%} ({h.status.value})")
            lines.append(f"  - {h.reasoning[:150]}")

        lines.extend([
            f"",
            f"## Recommendations ({len(report.recommendations)})",
            f"",
        ])
        for i, rec in enumerate(report.recommendations, 1):
            action = rec.get("action", rec.get("description", ""))
            priority = rec.get("priority", "medium")
            reasoning = rec.get("reasoning", rec.get("reason", ""))
            lines.append(f"{i}. **[{priority.upper()}]** {action}")
            if reasoning:
                lines.append(f"   - {reasoning}")

        return "\n".join(lines)

    # ══════════════════════════════════════════════════════════════
    #  TECHNICAL REPORT
    # ══════════════════════════════════════════════════════════════

    def generate_technical_report(
        self,
        report: AnalystReport,
        fmt: ReportFormat = ReportFormat.STRUCTURED,
    ) -> Any:
        """Generate a deep technical report for engineering/forensics teams."""
        structured = {
            "report_type": "technical",
            "report_id": report.report_id,
            "investigation_id": report.investigation_id,
            "full_attack_chain": report.attack_chain.to_dict() if report.attack_chain else {},
            "all_hypotheses": [h.to_dict() for h in report.hypotheses],
            "blast_radius_detail": report.blast_radius.to_dict() if report.blast_radius else {},
            "business_impact_detail": report.business_impact.to_dict() if report.business_impact else {},
            "confidence_detail": report.confidence_report.to_dict() if report.confidence_report else {},
            "narrative_detail": report.narrative.to_dict() if report.narrative else {},
            "all_recommendations": report.recommendations,
            "processing_time_ms": report.processing_time_ms,
            "llm_used": report.llm_used,
        }

        if fmt == ReportFormat.JSON:
            import json
            return json.dumps(structured, indent=2, default=str)
        elif fmt == ReportFormat.MARKDOWN:
            import json
            return f"# Technical Report\n\n```json\n{json.dumps(structured, indent=2, default=str)}\n```"
        return structured

    # ══════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def _get_attack_vector(report: AnalystReport) -> str:
        """Extract the attack vector from the report."""
        if report.attack_chain and report.attack_chain.initial_access_vector:
            return report.attack_chain.initial_access_vector
        return "Unknown"

    @staticmethod
    def _get_timeline_summary(report: AnalystReport) -> Dict[str, Any]:
        """Get a summary of the attack timeline."""
        if report.narrative and report.narrative.events:
            events = report.narrative.events
            return {
                "event_count": len(events),
                "first_event": events[0].timestamp if events else None,
                "last_event": events[-1].timestamp if events else None,
                "estimated_duration_hours": report.narrative.attack_duration_hours,
                "time_to_detection_hours": report.narrative.time_to_detection_hours,
            }
        return {}

    @staticmethod
    def _get_threat_intel_summary(report: AnalystReport) -> Dict[str, Any]:
        """Summarize threat intelligence findings."""
        if report.attack_chain and report.attack_chain.diamond_model:
            dm = report.attack_chain.diamond_model
            return {
                "adversary_identified": dm.get("adversary", {}).get("identified", False),
                "adversary_count": len(dm.get("adversary", {}).get("actors", [])),
                "infrastructure_domains": len(dm.get("infrastructure", {}).get("domains", [])),
                "infrastructure_ips": len(dm.get("infrastructure", {}).get("ips", [])),
            }
        return {}

    @staticmethod
    def _get_mitre_summary(report: AnalystReport) -> Dict[str, Any]:
        """Summarize MITRE ATT&CK mapping."""
        if report.attack_chain:
            stages = report.attack_chain.stages
            observed = [s for s in stages if s.is_observed]
            return {
                "total_stages": len(stages),
                "observed_stages": len(observed),
                "primary_technique": report.attack_chain.primary_technique,
                "stages": [
                    {"name": s.stage_name, "observed": s.is_observed, "confidence": s.confidence}
                    for s in stages
                ],
            }
        return {}

    @staticmethod
    def _get_next_actions(report: AnalystReport) -> List[str]:
        """Generate next-action items from recommendations."""
        actions = []

        for rec in report.recommendations:
            priority = rec.get("priority", "")
            action_text = rec.get("action", rec.get("description", ""))
            if priority in ("immediate", "IMMEDIATE") and action_text:
                actions.append(f"[IMMEDIATE] {action_text}")

        if not actions:
            actions.append("Review analyst report for detailed findings")
            actions.append("Determine if incident requires formal response")
            actions.append("Update threat intelligence feeds with new indicators")

        return actions[:5]
