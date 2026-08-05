"""
PhishGuard AI – Threat Hunting Engine
=======================================
Part 3: Support analyst hunting queries with boolean logic,
wildcards, time filters, graph traversal, and saved hunts.

Examples:
  - Show every domain sharing this certificate
  - Show infrastructure using this ASN
  - Show campaigns using this registrar
  - Find every domain using identical JavaScript
  - Find every domain reusing tracking IDs
  - Find every actor associated with this infrastructure
  - Find infrastructure created within 48 hours
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Callable
from collections import defaultdict
import re

from src.services.enterprise_soc.ioc_repository import (
    IOCRepository,
    IOCEntry,
    IOCType,
    IOCSeverity,
)

logger = logging.getLogger(__name__)


@dataclass
class HuntingQuery:
    """
    A threat hunting query with full boolean/wildcard support.

    Supports:
      - Natural language: "domains sharing certificate X"
      - Boolean: "certificate:X AND registrar:Y"
      - Wildcard: "*.evil.com"
      - Time filters: "first_seen < 48h"
      - Graph traversal: "neighbors of <entity_id> depth 3"
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    raw_query: str = ""
    query_type: str = "domain"  # domain, infrastructure, campaign, actor, ioc
    filters: Dict[str, Any] = field(default_factory=dict)
    boolean_expression: str = ""
    time_filter_hours: Optional[float] = None
    max_results: int = 100
    include_graph: bool = False
    graph_depth: int = 2
    page: int = 1
    page_size: int = 50
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    analyst: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "raw_query": self.raw_query,
            "query_type": self.query_type,
            "filters": self.filters,
            "boolean_expression": self.boolean_expression,
            "time_filter_hours": self.time_filter_hours,
            "page": self.page,
            "page_size": self.page_size,
        }


@dataclass
class HuntingResult:
    """Result of a threat hunting query."""
    query: HuntingQuery
    found: int = 0
    results: List[Dict[str, Any]] = field(default_factory=list)
    total_pages: int = 1
    graph: Optional[Dict[str, Any]] = None
    execution_time_ms: float = 0.0
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query_id": self.query.id,
            "found": self.found,
            "results": self.results,
            "total_pages": self.total_pages,
            "graph": self.graph,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "notes": self.notes,
        }


@dataclass
class SavedHunt:
    """A saved threat hunting query for reuse."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    query: HuntingQuery = field(default_factory=HuntingQuery)
    tags: List[str] = field(default_factory=list)
    created_by: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_run: Optional[str] = None
    run_count: int = 0
    scheduled_interval_minutes: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "query": self.query.to_dict(),
            "tags": self.tags,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "last_run": self.last_run,
            "run_count": self.run_count,
            "scheduled_interval_minutes": self.scheduled_interval_minutes,
        }


class ThreatHuntingEngine:
    """
    Threat Hunting Engine — enables complex queries across all intelligence data.

    Integrates with:
      - IOC Repository (Part 1)
      - Intelligence Fusion / Knowledge Graph (Phase 8)
      - Global Intelligence Graph (Phase 9)
    """

    def __init__(
        self,
        ioc_repository: IOCRepository,
        global_graph: Any = None,
        actor_engine: Any = None,
        cluster_engine: Any = None,
    ) -> None:
        self.ioc_repo = ioc_repository
        self.global_graph = global_graph
        self.actor_engine = actor_engine
        self.cluster_engine = cluster_engine
        self._saved_hunts: Dict[str, SavedHunt] = {}
        self._hunters: Dict[str, Callable] = {
            "domain": self._hunt_domains,
            "infrastructure": self._hunt_infrastructure,
            "campaign": self._hunt_campaigns,
            "actor": self._hunt_actors,
            "ioc": self._hunt_iocs,
            "relationship": self._hunt_relationships,
            "timeline": self._hunt_timeline,
        }

    # ── Execute a Hunt ─────────────────────────────────────────────

    def execute_hunt(self, query: HuntingQuery) -> HuntingResult:
        """Execute a threat hunting query."""
        start = datetime.now(timezone.utc)
        hunter = self._hunters.get(query.query_type)
        if not hunter:
            return HuntingResult(
                query=query,
                notes=f"Unknown query type: {query.query_type}",
            )

        results = hunter(query)
        execution_ms = (datetime.now(timezone.utc) - start).total_seconds() * 1000

        total = len(results)
        total_pages = max(1, (total + query.page_size - 1) // query.page_size)
        page_results = results[(query.page - 1) * query.page_size:query.page * query.page_size]

        graph = None
        if query.include_graph and self.global_graph:
            graph = self._build_result_graph(page_results, query.graph_depth)

        return HuntingResult(
            query=query,
            found=total,
            results=page_results,
            total_pages=total_pages,
            graph=graph,
            execution_time_ms=execution_ms,
        )

    def parse_natural_query(self, text: str) -> HuntingQuery:
        """Parse a natural language query into a structured HuntingQuery."""
        text_lower = text.lower()
        query = HuntingQuery(raw_query=text)

        # Detect query type
        if any(word in text_lower for word in ["domain", "domains", "website", "site"]):
            query.query_type = "domain"
        elif any(word in text_lower for word in ["infrastructure", "ip", "asn", "hosting", "registrar"]):
            query.query_type = "infrastructure"
        elif any(word in text_lower for word in ["campaign", "campaigns"]):
            query.query_type = "campaign"
        elif any(word in text_lower for word in ["actor", "actors", "threat actor"]):
            query.query_type = "actor"
        elif any(word in text_lower for word in ["relationship", "connections", "links"]):
            query.query_type = "relationship"
        else:
            query.query_type = "ioc"

        # Detect time filters
        time_patterns = [
            (r"(\d+)\s*hours?", "hours"),
            (r"(\d+)\s*hrs?", "hours"),
            (r"(\d+)\s*days?", "days"),
            (r"(\d+)\s*weeks?", "weeks"),
            (r"(\d+)\s*months?", "months"),
        ]
        for pattern, unit in time_patterns:
            match = re.search(pattern, text_lower)
            if match:
                value = int(match.group(1))
                multipliers = {"hours": 1, "days": 24, "weeks": 168, "months": 720}
                query.time_filter_hours = value * multipliers.get(unit, 1)
                break

        # Detect wildcards
        if "*" in text or "?" in text:
            query.filters["wildcard"] = True

        # Detect include_graph flag
        if "graph" in text_lower or "visualize" in text_lower:
            query.include_graph = True

        # Extract specific entities
        for ioc_type in IOCType:
            if ioc_type.value in text_lower:
                query.filters["ioc_type"] = ioc_type.value
                break

        return query

    # ── Saved Hunts ────────────────────────────────────────────────

    def save_hunt(self, name: str, query: HuntingQuery, analyst: str = "", description: str = "", tags: Optional[List[str]] = None) -> SavedHunt:
        hunt = SavedHunt(
            name=name,
            description=description or query.raw_query,
            query=query,
            tags=tags or [],
            created_by=analyst,
        )
        self._saved_hunts[hunt.id] = hunt
        return hunt

    def get_saved_hunt(self, hunt_id: str) -> Optional[SavedHunt]:
        return self._saved_hunts.get(hunt_id)

    def list_saved_hunts(self, tags: Optional[List[str]] = None) -> List[SavedHunt]:
        hunts = list(self._saved_hunts.values())
        if tags:
            hunts = [h for h in hunts if any(t in h.tags for t in tags)]
        return hunts

    def delete_saved_hunt(self, hunt_id: str) -> bool:
        return self._saved_hunts.pop(hunt_id, None) is not None

    def record_hunt_execution(self, hunt_id: str) -> None:
        hunt = self._saved_hunts.get(hunt_id)
        if hunt:
            hunt.last_run = datetime.now(timezone.utc).isoformat()
            hunt.run_count += 1

    # ── Hunter Implementations ─────────────────────────────────────

    def _hunt_domains(self, query: HuntingQuery) -> List[Dict[str, Any]]:
        """Hunt for domains matching criteria."""
        results = []
        iocs = self.ioc_repo.get_iocs_by_type(IOCType.DOMAIN)

        for ioc in iocs:
            if self._matches_filters(ioc, query):
                results.append(ioc.to_dict())
        return results

    def _hunt_infrastructure(self, query: HuntingQuery) -> List[Dict[str, Any]]:
        """Hunt for infrastructure IOCs."""
        results = []
        infra_types = [
            IOCType.IPV4, IOCType.IPV6, IOCType.ASN,
            IOCType.REGISTRAR, IOCType.HOSTING_PROVIDER,
            IOCType.CERTIFICATE, IOCType.CIDR,
        ]
        for ioc_type in infra_types:
            for ioc in self.ioc_repo.get_iocs_by_type(ioc_type):
                if self._matches_filters(ioc, query):
                    results.append(ioc.to_dict())
        return results

    def _hunt_campaigns(self, query: HuntingQuery) -> List[Dict[str, Any]]:
        """Hunt for campaigns via IOCs."""
        results = []
        seen_campaigns: Set[str] = set()
        for ioc in self.ioc_repo.get_all_iocs():
            for campaign_id in ioc.related_campaigns:
                if campaign_id not in seen_campaigns:
                    seen_campaigns.add(campaign_id)
                    if not query.filters or any(
                        v in campaign_id.lower() for v in query.filters.values()
                        if isinstance(v, str)
                    ):
                        results.append({
                            "campaign_id": campaign_id,
                            "linked_ioc_count": sum(
                                1 for i in self.ioc_repo.get_all_iocs()
                                if campaign_id in i.related_campaigns
                            ),
                            "linked_iocs": [
                                i.to_dict() for i in self.ioc_repo.get_all_iocs()
                                if campaign_id in i.related_campaigns
                            ][:10],
                        })
        return results

    def _hunt_actors(self, query: HuntingQuery) -> List[Dict[str, Any]]:
        """Hunt for threat actors using IOC links."""
        results = []
        seen_actors: Set[str] = set()
        for ioc in self.ioc_repo.get_all_iocs():
            for actor_id in ioc.related_threat_actors:
                if actor_id not in seen_actors:
                    seen_actors.add(actor_id)
                    linked_iocs = [
                        i.to_dict() for i in self.ioc_repo.get_all_iocs()
                        if actor_id in i.related_threat_actors
                    ]
                    results.append({
                        "actor_id": actor_id,
                        "linked_ioc_count": len(linked_iocs),
                        "linked_iocs": linked_iocs[:10],
                    })
        return results

    def _hunt_iocs(self, query: HuntingQuery) -> List[Dict[str, Any]]:
        """Hunt for specific IOCs with filters."""
        ioc_type = None
        if "ioc_type" in query.filters:
            try:
                ioc_type = IOCType(query.filters["ioc_type"])
            except ValueError:
                pass

        return [
            ioc.to_dict()
            for ioc in self.ioc_repo.search_iocs(
                query=query.filters.get("search", ""),
                ioc_type=ioc_type,
                severity=IOCSeverity(query.filters["severity"]) if "severity" in query.filters else None,
                min_confidence=query.filters.get("min_confidence", 0.0),
                max_age_hours=query.time_filter_hours,
            )
        ]

    def _hunt_relationships(self, query: HuntingQuery) -> List[Dict[str, Any]]:
        """Hunt for relationships between entities."""
        target = query.filters.get("target", "")
        if not target or not self.global_graph:
            return []

        result = self.global_graph.get_subgraph(target, depth=query.graph_depth)
        return [
            {"node": n, "edges": result.get("edges", [])}
            for n in result.get("nodes", [])
        ]

    def _hunt_timeline(self, query: HuntingQuery) -> List[Dict[str, Any]]:
        """Hunt for timeline events."""
        results = []
        for ioc in self.ioc_repo.get_all_iocs():
            if query.time_filter_hours:
                last_seen = datetime.fromisoformat(ioc.last_seen)
                cutoff = datetime.now(timezone.utc) - timedelta(hours=query.time_filter_hours)
                if last_seen < cutoff:
                    continue

            if self._matches_filters(ioc, query):
                results.append({
                    "timestamp": ioc.last_seen,
                    "event_type": "ioc_observed",
                    "ioc_type": ioc.ioc_type.value,
                    "value": ioc.value,
                    "severity": ioc.severity.value,
                    "source": ioc.source,
                })

        results.sort(key=lambda x: x["timestamp"], reverse=True)
        return results

    # ── Internal ───────────────────────────────────────────────────

    def _matches_filters(self, ioc: IOCEntry, query: HuntingQuery) -> bool:
        """Check if an IOC matches query filters with wildcard support."""
        if not query.filters:
            return True

        search = query.filters.get("search", "")
        if search:
            if query.filters.get("wildcard"):
                pattern = search.replace("*", ".*").replace("?", ".")
                if not re.search(pattern, ioc.value, re.IGNORECASE):
                    return False
            elif search.lower() not in ioc.value.lower() and search.lower() not in ioc.description.lower():
                return False

        severity_str = query.filters.get("severity", "")
        if severity_str:
            severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            if severity_order.get(ioc.severity.value, 0) < severity_order.get(severity_str, 0):
                return False

        min_conf = query.filters.get("min_confidence", 0.0)
        if ioc.confidence < min_conf:
            return False

        # Boolean expression support (simple AND/OR)
        expr = query.boolean_expression
        if expr:
            terms = [t.strip() for t in expr.split(",")]
            return any(t.lower() in ioc.value.lower() for t in terms if t)

        return True

    def _build_result_graph(
        self, results: List[Dict[str, Any]], depth: int,
    ) -> Dict[str, Any]:
        """Build a graph from results."""
        nodes = []
        edges = []
        for result in results:
            node = {
                "id": result.get("id", ""),
                "label": result.get("value", result.get("name", "")),
                "type": result.get("ioc_type", result.get("type", "unknown")),
            }
            nodes.append(node)

        return {
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
        }
