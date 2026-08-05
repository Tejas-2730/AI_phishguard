"""
PhishGuard AI – Campaign Report Generator
============================================
Phase 14: Generates comprehensive campaign reports in multiple formats.

Produces:
  - Campaign Summary
  - Executive Campaign Report
  - Threat Intelligence Report
  - Threat Actor Report
  - Victim Report
  - Infrastructure Report
  - Timeline Report

Supports JSON, Markdown, and PDF-ready structured output.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.campaign.campaign_models import (
    ThreatCampaign,
)

logger = logging.getLogger(__name__)


class CampaignReportGenerator:
    """
    Campaign Report Generator — produces comprehensive campaign reports.
    """

    def __init__(self) -> None:
        logger.info("CampaignReportGenerator initialized")

    def generate_campaign_summary(
        self,
        campaign: ThreatCampaign,
        fmt: str = "structured",
    ) -> Any:
        """Generate a campaign summary report."""
        report = {
            "report_type": "campaign_summary",
            "campaign_id": campaign.campaign_id,
            "name": campaign.name,
            "description": campaign.description,
            "status": campaign.status.value,
            "incident_count": campaign.incident_count,
            "infrastructure_clusters": len(campaign.infrastructure_clusters),
            "threat_actor": campaign.threat_actor.actor_name if campaign.threat_actor else "Unknown",
            "attribution_confidence": campaign.threat_actor.confidence_score if campaign.threat_actor else 0,
            "risk": campaign.risk.to_dict() if campaign.risk else {},
            "first_seen": campaign.first_seen,
            "last_seen": campaign.last_seen,
            "active_duration_days": campaign.active_duration_days,
            "overall_confidence": campaign.overall_confidence,
            "false_positive": campaign.false_positive,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

        if fmt == "json":
            import json
            return json.dumps(report, indent=2, default=str)
        return report

    def generate_executive_report(
        self,
        campaign: ThreatCampaign,
        fmt: str = "structured",
    ) -> Any:
        """Generate an executive-level campaign report."""
        if not campaign.risk:
            return {"error": "Campaign risk not assessed"}

        risk = campaign.risk
        report = {
            "report_type": "executive_campaign",
            "campaign_id": campaign.campaign_id,
            "campaign_name": campaign.name,
            "executive_summary": (
                f"Threat campaign identified involving {campaign.incident_count} incidents "
                f"with {len(campaign.infrastructure_clusters)} infrastructure clusters. "
                f"Risk severity: {risk.severity.upper()} (score: {risk.overall_score:.0f}/100). "
                f"Attributed to {campaign.threat_actor.actor_name if campaign.threat_actor else 'unknown actor'}."
            ),
            "risk_assessment": risk.to_dict(),
            "key_incidents": [
                {
                    "incident_id": i.incident_id,
                    "risk_score": i.risk_score,
                    "root_cause": i.root_cause,
                }
                for i in campaign.incidents[:5]
            ],
            "actor": campaign.threat_actor.to_dict() if campaign.threat_actor else {},
            "infrastructure_summary": {
                "total_clusters": len(campaign.infrastructure_clusters),
                "shared_ips": sum(len(c.shared_ips) for c in campaign.infrastructure_clusters),
                "shared_domains": sum(len(c.shared_dns) for c in campaign.infrastructure_clusters),
            },
            "recommendations": self._generate_recommendations(campaign),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

        if fmt == "json":
            import json
            return json.dumps(report, indent=2, default=str)
        elif fmt == "markdown":
            return self._executive_markdown(campaign, report)
        return report

    def generate_threat_intel_report(
        self,
        campaign: ThreatCampaign,
        fmt: str = "structured",
    ) -> Any:
        """Generate a threat intelligence report focused on indicators."""
        report = {
            "report_type": "threat_intel",
            "campaign_id": campaign.campaign_id,
            "campaign_name": campaign.name,
            "threat_actor": campaign.threat_actor.to_dict() if campaign.threat_actor else {},
            "shared_ttps": campaign.shared_ttps[:20],
            "shared_iocs": campaign.shared_iocs[:30],
            "infrastructure_clusters": [c.to_dict() for c in campaign.infrastructure_clusters],
            "timeline_events": len(campaign.timeline),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

        if fmt == "json":
            import json
            return json.dumps(report, indent=2, default=str)
        return report

    def generate_actor_report(
        self,
        campaign: ThreatCampaign,
        fmt: str = "structured",
    ) -> Any:
        """Generate a threat actor-focused report."""
        if not campaign.threat_actor:
            return {"error": "No threat actor attributed"}

        report = {
            "report_type": "threat_actor",
            "campaign_id": campaign.campaign_id,
            "actor": campaign.threat_actor.to_dict(),
            "campaigns_attributed": [campaign.name],
            "total_incidents": campaign.incident_count,
            "shared_ttps": campaign.shared_ttps[:15],
            "risk_severity": campaign.risk.severity if campaign.risk else "unknown",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

        if fmt == "json":
            import json
            return json.dumps(report, indent=2, default=str)
        return report

    def generate_infrastructure_report(
        self,
        campaign: ThreatCampaign,
        fmt: str = "structured",
    ) -> Any:
        """Generate an infrastructure-focused report."""
        report = {
            "report_type": "infrastructure",
            "campaign_id": campaign.campaign_id,
            "clusters": [c.to_dict() for c in campaign.infrastructure_clusters],
            "shared_iocs": campaign.shared_iocs[:20],
            "total_clusters": len(campaign.infrastructure_clusters),
            "total_iocs": campaign.total_iocs,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

        if fmt == "json":
            import json
            return json.dumps(report, indent=2, default=str)
        return report

    def generate_timeline_report(
        self,
        campaign: ThreatCampaign,
        fmt: str = "structured",
    ) -> Any:
        """Generate a timeline-focused report."""
        report = {
            "report_type": "timeline",
            "campaign_id": campaign.campaign_id,
            "events": [e.to_dict() for e in campaign.timeline],
            "total_events": len(campaign.timeline),
            "first_event": campaign.timeline[0].to_dict() if campaign.timeline else None,
            "last_event": campaign.timeline[-1].to_dict() if campaign.timeline else None,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

        if fmt == "json":
            import json
            return json.dumps(report, indent=2, default=str)
        return report

    # ── Helpers ──────────────────────────────────────────────────

    def _executive_markdown(
        self,
        campaign: ThreatCampaign,
        data: Dict[str, Any],
    ) -> str:
        """Generate markdown executive report."""
        lines = [
            f"# Executive Campaign Report",
            f"",
            f"**Campaign:** {data.get('campaign_name', 'Unknown')}",
            f"**ID:** {data.get('campaign_id', '')}",
            f"**Status:** {getattr(campaign, 'status', 'identified').value}",
            f"",
            f"## Executive Summary",
            f"",
            f"{data.get('executive_summary', '')}",
            f"",
            f"## Risk Assessment",
            f"",
        ]

        if campaign.risk:
            risk = campaign.risk.to_dict()
            for key, value in risk.items():
                if key != "reasoning":
                    lines.append(f"- **{key.replace('_', ' ').title()}:** {value}")

        if data.get("actor", {}).get("actor_name"):
            lines.extend([
                f"",
                f"## Threat Actor",
                f"",
                f"- **Actor:** {data['actor']['actor_name']}",
                f"- **Confidence:** {data['actor'].get('confidence_score', 0):.0%}",
            ])

        if data.get("recommendations"):
            lines.extend([
                f"",
                f"## Recommendations",
                f"",
            ])
            for rec in data["recommendations"]:
                lines.append(f"- {rec}")

        return "\n".join(lines)

    @staticmethod
    def _generate_recommendations(campaign: ThreatCampaign) -> List[str]:
        """Generate campaign-level recommendations."""
        recs = []

        if campaign.incident_count >= 3:
            recs.append("Initiate formal incident response process — active campaign detected")
        if campaign.infrastructure_clusters:
            recs.append("Block all identified infrastructure indicators at network perimeter")
        if campaign.threat_actor and campaign.threat_actor.actor_name != "Unknown":
            recs.append(f"Apply threat intelligence feeds for {campaign.threat_actor.actor_name}")
        if campaign.hunt_suggestions:
            recs.append(f"Execute {len(campaign.hunt_suggestions)} proactive threat hunting queries")

        recs.append("Document campaign findings in SOC case management system")
        recs.append("Update detection rules to cover identified TTP patterns")

        return recs
