"""
PhishGuard AI – Hunt Executor
===============================
Phase 15: Execute autonomous threat hunts using the Connector Framework.

Executes hunts by:
1. Querying IOC repository for matching IOCs
2. Searching connectors for new indicators
3. Correlating findings with existing entities
4. Updating the knowledge graph with results
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
    ThreatHuntRecommendation,
    HuntResult,
)

logger = logging.getLogger(__name__)


class HuntExecutor:
    """
    Executes autonomous threat hunts.

    Reuses the existing Connector Framework for data collection.
    Integrates with IOCRepository, KnowledgeGraph, and CampaignEngine.
    """

    def __init__(
        self,
        ioc_repository: Any = None,
        knowledge_graph: Any = None,
        campaign_engine: Any = None,
        connector_registry: Any = None,
        threat_intel: Any = None,
    ) -> None:
        self.ioc_repo = ioc_repository
        self.knowledge_graph = knowledge_graph
        self.campaign_engine = campaign_engine
        self.connector_registry = connector_registry
        self.threat_intel = threat_intel

    def execute_recommendation(
        self,
        recommendation: ThreatHuntRecommendation,
    ) -> HuntResult:
        """Execute a single hunt recommendation."""
        result = HuntResult(
            hunt_id=str(uuid.uuid4()),
            recommendation_id=recommendation.id,
            status="running",
            started_at=datetime.now(timezone.utc).isoformat(),
        )

        try:
            start = datetime.now(timezone.utc)

            if recommendation.hunt_type == "ioc":
                self._execute_ioc_hunt(recommendation, result)
            elif recommendation.hunt_type == "infrastructure":
                self._execute_infrastructure_hunt(recommendation, result)
            elif recommendation.hunt_type == "campaign":
                self._execute_campaign_hunt(recommendation, result)
            elif recommendation.hunt_type == "actor":
                self._execute_actor_hunt(recommendation, result)
            elif recommendation.hunt_type == "relationship":
                self._execute_relationship_hunt(recommendation, result)
            elif recommendation.hunt_type == "anomaly":
                self._execute_anomaly_hunt(recommendation, result)
            else:
                self._execute_generic_hunt(recommendation, result)

            elapsed = (datetime.now(timezone.utc) - start).total_seconds() * 1000
            result.execution_time_ms = elapsed
            result.status = "completed"
            result.completed_at = datetime.now(timezone.utc).isoformat()

            self._publish_hunt_results(result)

        except Exception as e:
            logger.error("Hunt execution failed: %s", e)
            result.status = "failed"
            result.error = str(e)
            result.completed_at = datetime.now(timezone.utc).isoformat()

        return result

    def execute_batch(
        self, recommendations: List[ThreatHuntRecommendation],
        max_concurrent: int = 3,
    ) -> List[HuntResult]:
        """Execute multiple hunt recommendations."""
        results = []
        for rec in recommendations[:max_concurrent]:
            result = self.execute_recommendation(rec)
            results.append(result)
        return results

    # ── Hunt Types ────────────────────────────────────────────────────────

    def _execute_ioc_hunt(
        self, recommendation: ThreatHuntRecommendation, result: HuntResult,
    ) -> None:
        """Execute an IOC-based hunt."""
        findings_found = 0
        iocs_found = 0

        # Search IOC repository
        if self.ioc_repo:
            for target in recommendation.target_values:
                matches = self.ioc_repo.search_iocs(query=target)
                for match in matches:
                    finding = {
                        "ioc_id": str(getattr(match, 'id', '')),
                        "ioc_type": str(getattr(match, 'ioc_type', '')),
                        "value": str(getattr(match, 'value', '')),
                        "confidence": float(getattr(match, 'confidence', 0.5)),
                        "source": recommendation.source,
                        "hunt_type": "ioc",
                    }
                    result.findings.append(finding)
                    findings_found += 1

                    if getattr(match, 'confidence', 0) > 0.7:
                        result.new_iocs.append(finding)
                        iocs_found += 1

            # Query connectors for new IOCs
            if self.connector_registry:
                for connector_name in recommendation.connectors:
                    try:
                        connector = self.connector_registry.get_connector(connector_name)
                        if connector and hasattr(connector, 'search_iocs'):
                            connector_results = connector.search_iocs(
                                recommendation.target_values,
                            )
                            for cr in (connector_results or []):
                                result.findings.append({
                                    "_type": "ioc",
                                    "source_connector": connector_name,
                                    "value": str(cr),
                                    "hunt_type": "connector_ioc",
                                })
                                findings_found += 1
                    except Exception:
                        pass

        result.iocs_found = iocs_found
        result.evidence_found = findings_found

    def _execute_infrastructure_hunt(
        self, recommendation: ThreatHuntRecommendation, result: HuntResult,
    ) -> None:
        """Execute an infrastructure-based hunt."""
        if not self.ioc_repo:
            return

        for target in recommendation.target_values:
            infra_types = self.ioc_repo.get_iocs_by_type(
                SOCKnowledgeType.IPV4.value,
            ) if hasattr(self.ioc_repo, 'get_iocs_by_type') else []

            for ioc in infra_types:
                value = getattr(ioc, 'value', '')
                if target.lower() in str(value).lower():
                    result.findings.append({
                        "_type": "infrastructure",
                        "ioc_type": "ipv4",
                        "value": str(value),
                        "confidence": float(getattr(ioc, 'confidence', 0.5)),
                        "hunt_type": "infrastructure",
                    })

    def _execute_campaign_hunt(
        self, recommendation: ThreatHuntRecommendation, result: HuntResult,
    ) -> None:
        """Execute a campaign-based hunt."""
        if self.campaign_engine and hasattr(self.campaign_engine, 'get_campaign'):
            campaign = self.campaign_engine.get_campaign(
                recommendation.related_campaign_id,
            )
            if campaign and isinstance(campaign, dict):
                for incident in campaign.get("incidents", []):
                    result.findings.append({
                        "_type": "campaign_incident",
                        "incident_id": incident.get("incident_id", ""),
                        "status": incident.get("status", ""),
                        "hunt_type": "campaign",
                    })

    def _execute_actor_hunt(
        self, recommendation: ThreatHuntRecommendation, result: HuntResult,
    ) -> None:
        """Execute a threat actor-based hunt."""
        if self.ioc_repo:
            for target in recommendation.target_values:
                actor_iocs = self.ioc_repo.search_iocs(query=target)
                for ioc in actor_iocs:
                    result.findings.append({
                        "_type": "actor_ioc",
                        "value": str(getattr(ioc, 'value', '')),
                        "ioc_type": str(getattr(ioc, 'ioc_type', '')),
                        "confidence": float(getattr(ioc, 'confidence', 0.5)),
                        "hunt_type": "actor",
                    })

    def _execute_relationship_hunt(
        self, recommendation: ThreatHuntRecommendation, result: HuntResult,
    ) -> None:
        """Execute a relationship-based hunt."""
        if self.knowledge_graph:
            for target in recommendation.target_values:
                nodes = self.knowledge_graph.search_nodes(query=target)
                for node in nodes:
                    neighbors = self.knowledge_graph.get_neighbors(node.id)
                    for neighbor, rel in neighbors:
                        result.findings.append({
                            "_type": "relationship",
                            "source_id": node.id,
                            "source_name": node.name,
                            "target_id": neighbor.id,
                            "target_name": neighbor.name,
                            "relation_type": rel.relation_type.value,
                            "hunt_type": "relationship",
                        })

    def _execute_anomaly_hunt(
        self, recommendation: ThreatHuntRecommendation, result: HuntResult,
    ) -> None:
        """Execute an anomaly-based hunt (no specific targets)."""
        if self.knowledge_graph:
            all_nodes = self.knowledge_graph.get_all_nodes()
            high_risk = [n for n in all_nodes if n.risk_score >= 7.0]
            for node in high_risk[:20]:
                result.findings.append({
                    "_type": "anomaly_high_risk",
                    "node_id": node.id,
                    "name": node.name,
                    "entity_type": node.entity_type.value,
                    "risk_score": node.risk_score,
                    "hunt_type": "anomaly",
                })

    def _execute_generic_hunt(
        self, recommendation: ThreatHuntRecommendation, result: HuntResult,
    ) -> None:
        """Execute a generic hunt."""
        if self.ioc_repo:
            all_iocs = self.ioc_repo.get_all_iocs() if hasattr(self.ioc_repo, 'get_all_iocs') else []
            for ioc in all_iocs[:50]:
                result.findings.append({
                    "_type": "ioc",
                    "value": str(getattr(ioc, 'value', '')),
                    "ioc_type": str(getattr(ioc, 'ioc_type', '')),
                    "confidence": float(getattr(ioc, 'confidence', 0.5)),
                    "hunt_type": "generic",
                })

    def _publish_hunt_results(self, result: HuntResult) -> None:
        """Publish hunt results to the knowledge graph and campaign engine."""
        if not self.knowledge_graph:
            return

        for finding in result.findings:
            if finding.get("_type") in ("ioc", "infrastructure", "actor_ioc"):
                self.knowledge_graph.add_node_from_hunt(
                    entity_type=SOCKnowledgeType.IPV4,
                    name=str(finding.get("value", "")),
                    data=finding,
                    source=f"hunt_{result.hunt_id}",
                )
