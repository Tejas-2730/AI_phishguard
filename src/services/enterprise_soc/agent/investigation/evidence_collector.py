"""
PhishGuard AI – Evidence Collector
====================================
Phase 12.2: Automatically queries all SOC intelligence engines to collect
evidence related to an investigated event.

Sources queried:
  1. IOC Repository — matching IOCs, history, relationships
  2. Alert Engine — related alerts, severity changes
  3. Intelligence Timeline — previous events, campaign timeline
  4. Graph Explorer — connected domains, IP relationships, infrastructure reuse
  5. Threat Intelligence — reputation, malicious indicators, threat actors
  6. Threat Hunting — matching hunt results
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.investigation.investigation_models import (
    EvidenceItem,
    EvidenceSource,
)

logger = logging.getLogger(__name__)


class EvidenceCollector:
    """
    Evidence Collector — queries all SOC engines for evidence.

    Accepts SOC engine references via constructor injection to avoid
    circular imports and maintain loose coupling.

    Each evidence source returns structured EvidenceItem objects with
    source, timestamp, confidence, data, and relationship fields.
    """

    def __init__(
        self,
        ioc_repo: Any = None,
        alert_engine: Any = None,
        timeline_engine: Any = None,
        graph_explorer: Any = None,
        hunting_engine: Any = None,
        global_threat_service: Any = None,
    ) -> None:
        self._ioc_repo = ioc_repo
        self._alert_engine = alert_engine
        self._timeline_engine = timeline_engine
        self._graph_explorer = graph_explorer
        self._hunting_engine = hunting_engine
        self._global_threat = global_threat_service
        logger.info("EvidenceCollector initialized with %d sources",
                     sum(1 for s in [ioc_repo, alert_engine, timeline_engine,
                                     graph_explorer, hunting_engine] if s))

    # ══════════════════════════════════════════════════════════════
    #  MAIN COLLECTION
    # ══════════════════════════════════════════════════════════════

    def collect_all(
        self,
        domain: str = "",
        ioc_value: str = "",
        ioc_type: str = "",
        alert_id: str = "",
        event_id: str = "",
    ) -> List[EvidenceItem]:
        """
        Collect evidence from all available SOC engines for the given context.

        Args:
            domain: Target domain to investigate
            ioc_value: IOC value to look up
            ioc_type: IOC type (domain, ipv4, url, etc.)
            alert_id: Related alert ID
            event_id: Original event ID

        Returns:
            List of EvidenceItem objects sorted by confidence descending
        """
        all_evidence: List[EvidenceItem] = []

        # Collect from each available source
        sources = [
            ("ioc", self._collect_ioc_evidence),
            ("alerts", self._collect_alert_evidence),
            ("timeline", self._collect_timeline_evidence),
            ("graph", self._collect_graph_evidence),
            ("threat_intel", self._collect_threat_intel_evidence),
            ("hunting", self._collect_hunting_evidence),
        ]

        for source_name, collector in sources:
            try:
                evidence = collector(domain, ioc_value, ioc_type, alert_id)
                all_evidence.extend(evidence)
                logger.debug("Collected %d items from %s", len(evidence), source_name)
            except Exception as e:
                logger.warning("Evidence collection failed from %s: %s", source_name, e)

        # Sort by confidence descending
        all_evidence.sort(key=lambda e: e.confidence, reverse=True)

        return all_evidence

    # ══════════════════════════════════════════════════════════════
    #  IOC REPOSITORY EVIDENCE
    # ══════════════════════════════════════════════════════════════

    def _collect_ioc_evidence(
        self, domain: str, ioc_value: str, ioc_type: str, alert_id: str,
    ) -> List[EvidenceItem]:
        """Collect evidence from the IOC Repository."""
        evidence: List[EvidenceItem] = []
        if not self._ioc_repo:
            return evidence

        search_value = ioc_value or domain
        if not search_value:
            return evidence

        # Search for matching IOCs
        from src.services.enterprise_soc.ioc_repository import IOCType, IOCSeverity

        try:
            ioc_type_enum = IOCType(ioc_type) if ioc_type else None
            iocs = self._ioc_repo.search_iocs(
                query=search_value,
                ioc_type=ioc_type_enum,
                page_size=20,
            )

            for ioc in iocs:
                evidence.append(EvidenceItem(
                    source=EvidenceSource.IOC_REPOSITORY,
                    evidence_type="ioc_match",
                    confidence=ioc.confidence,
                    data={
                        "ioc_id": ioc.id,
                        "ioc_type": ioc.ioc_type.value,
                        "value": ioc.value,
                        "severity": ioc.severity.value,
                        "first_seen": ioc.first_seen,
                        "last_seen": ioc.last_seen,
                        "times_observed": ioc.times_observed,
                        "related_campaigns": ioc.related_campaigns,
                        "related_threat_actors": ioc.related_threat_actors,
                        "related_infrastructure": ioc.related_infrastructure,
                        "tags": ioc.tags,
                        "description": ioc.description,
                    },
                    relationship="ioc_match",
                    summary=f"Found {ioc.ioc_type.value} IOC: {ioc.value} "
                            f"(severity: {ioc.severity.value}, confidence: {ioc.confidence:.2f})",
                ))

            # If domain, get IPs associated with it
            if domain:
                for ioc in iocs:
                    if ioc.ioc_type in (IOCType.IPV4, IOCType.IPV6, IOCType.ASN,
                                        IOCType.REGISTRAR, IOCType.HOSTING_PROVIDER):
                        evidence.append(EvidenceItem(
                            source=EvidenceSource.IOC_REPOSITORY,
                            evidence_type="related_infrastructure",
                            confidence=ioc.confidence,
                            data={
                                "ioc_id": ioc.id,
                                "ioc_type": ioc.ioc_type.value,
                                "value": ioc.value,
                                "severity": ioc.severity.value,
                            },
                            relationship="related_infrastructure",
                            summary=f"Related infrastructure: {ioc.ioc_type.value} = {ioc.value}",
                        ))

        except Exception as e:
            logger.debug("IOC evidence collection error: %s", e)

        return evidence

    # ══════════════════════════════════════════════════════════════
    #  ALERT ENGINE EVIDENCE
    # ══════════════════════════════════════════════════════════════

    def _collect_alert_evidence(
        self, domain: str, ioc_value: str, ioc_type: str, alert_id: str,
    ) -> List[EvidenceItem]:
        """Collect evidence from the Alert Engine."""
        evidence: List[EvidenceItem] = []
        if not self._alert_engine:
            return evidence

        try:
            # Search alerts by domain
            if domain:
                alerts = self._alert_engine.search_alerts(
                    domain=domain,
                    page_size=20,
                )
                for alert in alerts:
                    evidence.append(EvidenceItem(
                        source=EvidenceSource.ALERT_ENGINE,
                        evidence_type="related_alert",
                        confidence=alert.confidence,
                        data={
                            "alert_id": alert.id,
                            "title": alert.title,
                            "priority": alert.priority.value,
                            "severity": alert.severity.value,
                            "source": alert.source.value,
                            "status": alert.status,
                            "created_at": alert.created_at,
                            "domain": alert.domain,
                            "ioc_count": len(alert.ioc_ids),
                            "recommended_action": alert.recommended_action,
                        },
                        relationship="related_alert",
                        summary=f"Related alert: {alert.title} "
                                f"(priority: {alert.priority.value}, status: {alert.status})",
                    ))

            # Get alert by specific ID
            if alert_id:
                alert = self._alert_engine.get_alert(alert_id)
                if alert:
                    evidence.append(EvidenceItem(
                        source=EvidenceSource.ALERT_ENGINE,
                        evidence_type="direct_alert",
                        confidence=alert.confidence,
                        data={
                            "alert_id": alert.id,
                            "title": alert.title,
                            "priority": alert.priority.value,
                            "severity": alert.severity.value,
                            "source": alert.source.value,
                            "status": alert.status,
                            "created_at": alert.created_at,
                            "domain": alert.domain,
                            "description": alert.description,
                            "evidence": alert.evidence,
                            "recommended_action": alert.recommended_action,
                        },
                        relationship="direct_trigger",
                        summary=f"Directly triggered alert: {alert.title}",
                    ))

            # Get unresolved alert counts for context
            counts = self._alert_engine.get_alert_counts()
            evidence.append(EvidenceItem(
                source=EvidenceSource.ALERT_ENGINE,
                evidence_type="alert_metadata",
                confidence=0.8,
                data={
                    "total_alerts": counts.get("total", 0),
                    "unresolved_count": counts.get("unresolved", 0),
                    "status_breakdown": counts.get("by_status", {}),
                    "priority_breakdown": counts.get("by_priority", {}),
                },
                relationship="system_context",
                summary=f"System has {counts.get('total', 0)} total alerts, "
                        f"{counts.get('unresolved', 0)} unresolved",
            ))

        except Exception as e:
            logger.debug("Alert evidence collection error: %s", e)

        return evidence

    # ══════════════════════════════════════════════════════════════
    #  INTELLIGENCE TIMELINE EVIDENCE
    # ══════════════════════════════════════════════════════════════

    def _collect_timeline_evidence(
        self, domain: str, ioc_value: str, ioc_type: str, alert_id: str,
    ) -> List[EvidenceItem]:
        """Collect evidence from the Intelligence Timeline."""
        evidence: List[EvidenceItem] = []
        if not self._timeline_engine:
            return evidence

        try:
            from src.services.enterprise_soc.intelligence_timeline import TimelineQuery

            search_domain = domain or ioc_value

            if search_domain:
                # Get domain timeline
                timeline_events = self._timeline_engine.get_domain_timeline(
                    search_domain, hours_back=720,  # 30 days
                )
                for event in timeline_events:
                    evidence.append(EvidenceItem(
                        source=EvidenceSource.INTELLIGENCE_TIMELINE,
                        evidence_type="timeline_event",
                        confidence=0.6,
                        data={
                            "event_id": event.id,
                            "timestamp": event.timestamp,
                            "event_type": event.event_type,
                            "title": event.title,
                            "severity": event.severity,
                            "source": event.source,
                            "domain": event.domain,
                            "metadata": event.metadata,
                        },
                        relationship="timeline_entry",
                        summary=f"Timeline: {event.title} ({event.event_type})",
                    ))

            # Get timeline statistics for context
            stats = self._timeline_engine.get_timeline_stats()
            evidence.append(EvidenceItem(
                source=EvidenceSource.INTELLIGENCE_TIMELINE,
                evidence_type="timeline_metadata",
                confidence=0.8,
                data={
                    "total_events": stats.get("total_events", 0),
                    "unique_domains": stats.get("unique_domains", 0),
                    "events_24h": stats.get("events_24h", 0),
                    "events_7d": stats.get("events_7d", 0),
                    "top_domains": stats.get("top_domains", []),
                },
                relationship="system_context",
                summary=f"Timeline has {stats.get('total_events', 0)} events across "
                        f"{stats.get('unique_domains', 0)} domains",
            ))

        except Exception as e:
            logger.debug("Timeline evidence collection error: %s", e)

        return evidence

    # ══════════════════════════════════════════════════════════════
    #  GRAPH EXPLORER EVIDENCE
    # ══════════════════════════════════════════════════════════════

    def _collect_graph_evidence(
        self, domain: str, ioc_value: str, ioc_type: str, alert_id: str,
    ) -> List[EvidenceItem]:
        """Collect evidence from the Graph Explorer."""
        evidence: List[EvidenceItem] = []
        if not self._graph_explorer:
            return evidence

        try:
            from src.services.enterprise_soc.graph_explorer import ExplorerQuery, GraphLayout

            search_value = ioc_value or domain
            if not search_value:
                return evidence

            # Explore infrastructure graph
            infra_query = ExplorerQuery(
                graph_type="infrastructure",
                center_entity_id=search_value,
                depth=2,
                max_nodes=50,
                layout=GraphLayout.FORCE_DIRECTED,
            )
            infra_result = self._graph_explorer.explore(infra_query)

            if infra_result.nodes:
                evidence.append(EvidenceItem(
                    source=EvidenceSource.GRAPH_EXPLORER,
                    evidence_type="infrastructure_graph",
                    confidence=0.7,
                    data={
                        "node_count": infra_result.node_count,
                        "edge_count": infra_result.edge_count,
                        "nodes": infra_result.nodes[:20],
                        "edges": infra_result.edges[:30],
                        "execution_time_ms": infra_result.execution_time_ms,
                    },
                    relationship="infrastructure_relationships",
                    summary=f"Graph explorer found {infra_result.node_count} nodes and "
                            f"{infra_result.edge_count} edges in infrastructure graph",
                ))

            # Explore IOC graph
            ioc_query = ExplorerQuery(
                graph_type="ioc",
                center_entity_id=search_value,
                depth=1,
                max_nodes=50,
                layout=GraphLayout.FORCE_DIRECTED,
            )
            ioc_result = self._graph_explorer.explore(ioc_query)

            if ioc_result.nodes:
                evidence.append(EvidenceItem(
                    source=EvidenceSource.GRAPH_EXPLORER,
                    evidence_type="ioc_graph",
                    confidence=0.7,
                    data={
                        "node_count": ioc_result.node_count,
                        "edge_count": ioc_result.edge_count,
                        "nodes": ioc_result.nodes[:20],
                    },
                    relationship="ioc_relationships",
                    summary=f"Graph explorer found {ioc_result.node_count} related IOC nodes",
                ))

        except Exception as e:
            logger.debug("Graph evidence collection error: %s", e)

        return evidence

    # ══════════════════════════════════════════════════════════════
    #  THREAT INTELLIGENCE EVIDENCE
    # ══════════════════════════════════════════════════════════════

    def _collect_threat_intel_evidence(
        self, domain: str, ioc_value: str, ioc_type: str, alert_id: str,
    ) -> List[EvidenceItem]:
        """Collect evidence from Global Threat Intelligence (if available)."""
        evidence: List[EvidenceItem] = []
        if not self._global_threat:
            return evidence

        try:
            search_value = ioc_value or domain
            if not search_value:
                return evidence

            # Check reputation if available
            if hasattr(self._global_threat, 'check_reputation'):
                reputation = self._global_threat.check_reputation(search_value)
                if reputation:
                    evidence.append(EvidenceItem(
                        source=EvidenceSource.THREAT_INTELLIGENCE,
                        evidence_type="reputation_check",
                        confidence=reputation.get("confidence", 0.5),
                        data=reputation,
                        relationship="reputation_lookup",
                        summary=f"Threat intel reputation: {reputation.get('verdict', 'unknown')}",
                    ))

            # Check for threat actor associations
            if hasattr(self._global_threat, 'find_related_actors'):
                actors = self._global_threat.find_related_actors(search_value)
                if actors:
                    evidence.append(EvidenceItem(
                        source=EvidenceSource.THREAT_INTELLIGENCE,
                        evidence_type="threat_actors",
                        confidence=0.7,
                        data={"actors": actors[:10]},
                        relationship="threat_actor_link",
                        summary=f"Linked to {len(actors)} known threat actors",
                    ))

        except Exception as e:
            logger.debug("Threat intel evidence collection error: %s", e)

        return evidence

    # ══════════════════════════════════════════════════════════════
    #  THREAT HUNTING EVIDENCE
    # ══════════════════════════════════════════════════════════════

    def _collect_hunting_evidence(
        self, domain: str, ioc_value: str, ioc_type: str, alert_id: str,
    ) -> List[EvidenceItem]:
        """Collect evidence from Threat Hunting results."""
        evidence: List[EvidenceItem] = []
        if not self._hunting_engine:
            return evidence

        try:
            from src.services.enterprise_soc.threat_hunting import HuntingQuery

            search_value = ioc_value or domain
            if not search_value:
                return evidence

            # Execute a focused hunt
            query = HuntingQuery(
                raw_query=search_value,
                query_type=ioc_type or "domain",
                max_results=20,
            )
            result = self._hunting_engine.execute_hunt(query)

            if result.found > 0:
                evidence.append(EvidenceItem(
                    source=EvidenceSource.THREAT_HUNTING,
                    evidence_type="hunt_result",
                    confidence=result.confidence if hasattr(result, 'confidence') else 0.6,
                    data={
                        "found": result.found,
                        "results": [r.to_dict() if hasattr(r, 'to_dict') else r
                                    for r in result.results[:10]],
                        "execution_time_ms": result.execution_time_ms if hasattr(result, 'execution_time_ms') else 0,
                    },
                    relationship="threat_hunt_match",
                    summary=f"Threat hunt returned {result.found} results for '{search_value}'",
                ))

        except Exception as e:
            logger.debug("Hunting evidence collection error: %s", e)

        return evidence

    # ══════════════════════════════════════════════════════════════
    #  HELPER: Extract domain from event data
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def extract_domain(data: Dict[str, Any]) -> str:
        """Extract the primary domain from event data."""
        for key in ("domain", "target_domain", "ioc_value", "value"):
            val = data.get(key, "")
            if val:
                return val
        return ""

    @staticmethod
    def extract_ioc_type(data: Dict[str, Any]) -> str:
        """Extract IOC type from event data."""
        return data.get("ioc_type", data.get("ioc_type", ""))
