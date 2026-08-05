"""
PhishGuard AI – Relationship Builder
======================================
Phase 15: Build and maintain relationships in the SOC knowledge graph.

Creates relationships between nodes based on shared attributes,
observed interactions, and inferred connections.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
)

logger = logging.getLogger(__name__)


class RelationshipBuilder:
    """
    Builds and maintains relationships in the Cyber Knowledge Graph.

    Creates typed relationships between nodes based on:
    - Shared attributes (IP, ASN, domain, certificate, etc.)
    - Observed interactions (authentication, execution, connection)
    - Inferred patterns (shared infrastructure, same threat actor)
    """

    def __init__(self, knowledge_graph: Any = None) -> None:
        self.knowledge_graph = knowledge_graph
        self._builders: Dict[str, Any] = {}
        self._relationship_count = 0

    def build_from_ioc_shared_attributes(
        self,
        nodes: List[KnowledgeNode],
    ) -> List[KnowledgeRelationship]:
        """Build relationships from shared IOCs/attributes between nodes."""
        created: List[KnowledgeRelationship] = []
        if not self.knowledge_graph or len(nodes) < 2:
            return created

        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                shared = self._find_shared_attributes(nodes[i], nodes[j])
                if shared:
                    rel = self.knowledge_graph.add_relationship(
                        source_id=nodes[i].id,
                        target_id=nodes[j].id,
                        relation_type=SOCKnowledgeRelation.SHARES_ATTRIBUTE,
                        weight=len(shared) * 0.3,
                        properties={"shared_attributes": shared},
                        confidence=0.7,
                        automatic=True,
                    )
                    if rel:
                        created.append(rel)

        return created

    def build_observed_interaction(
        self,
        source_node: KnowledgeNode,
        target_node: KnowledgeNode,
        interaction_type: str,
        properties: Optional[Dict[str, Any]] = None,
    ) -> Optional[KnowledgeRelationship]:
        """Build a relationship from an observed interaction."""
        if not self.knowledge_graph:
            return None

        relation_map = {
            "connects": SOCKnowledgeRelation.CONNECTS_TO,
            "authenticates": SOCKnowledgeRelation.AUTHENTICATED_TO,
            "hosts": SOCKnowledgeRelation.HOSTED_BY,
            "resolves": SOCKnowledgeRelation.RESOLVES_TO,
            "uses": SOCKnowledgeRelation.USES,
            "installed_on": SOCKnowledgeRelation.INSTALLED_ON,
            "executed_on": SOCKnowledgeRelation.EXECUTED_ON,
            "compromised": SOCKnowledgeRelation.COMPROMISED,
            "communicates": SOCKnowledgeRelation.COMMUNICATES_WITH,
        }

        rel_type = relation_map.get(interaction_type, SOCKnowledgeRelation.CORRELATED_WITH)

        return self.knowledge_graph.add_relationship(
            source_id=source_node.id,
            target_id=target_node.id,
            relation_type=rel_type,
            weight=1.0,
            properties={
                "interaction_type": interaction_type,
                "observed_at": datetime.now(timezone.utc).isoformat(),
                **(properties or {}),
            },
            confidence=0.8,
            automatic=True,
        )

    def build_from_knowledge_graph(self) -> int:
        """Batch build relationships from existing knowledge graph data."""
        if not self.knowledge_graph:
            return 0

        nodes = self.knowledge_graph.get_all_nodes()
        created_count = 0

        # Group by type for relationship discovery
        by_type: Dict[str, List[KnowledgeNode]] = {}
        for node in nodes:
            etype = node.entity_type.value
            if etype not in by_type:
                by_type[etype] = []
            by_type[etype].append(node)

        # Build infrastructure-sharing relationships
        if "ipv4" in by_type and "domain" in by_type:
            for ip_node in by_type["ipv4"]:
                for domain_node in by_type["domain"]:
                    if self._check_attribute_shared(ip_node, domain_node, "ip"):
                        rel = self.knowledge_graph.add_relationship(
                            source_id=domain_node.id,
                            target_id=ip_node.id,
                            relation_type=SOCKnowledgeRelation.RESOLVES_TO,
                            weight=0.8,
                            confidence=0.7,
                            automatic=True,
                        )
                        if rel:
                            created_count += 1

        return created_count

    def add_builder(self, name: str, builder_func: Any) -> None:
        """Register a custom relationship builder function."""
        self._builders[name] = builder_func

    def run_builders(self, context: Optional[Dict[str, Any]] = None) -> int:
        """Run all registered relationship builders."""
        total = 0
        for name, builder in self._builders.items():
            try:
                result = builder(self.knowledge_graph, context or {})
                total += result or 0
            except Exception as e:
                logger.error("Relationship builder '%s' failed: %s", name, e)
        return total

    @staticmethod
    def _find_shared_attributes(
        a: KnowledgeNode, b: KnowledgeNode,
    ) -> List[str]:
        """Find shared attributes between two nodes."""
        shared: List[str] = []
        props_a = {k.lower(): str(v).lower() for k, v in a.properties.items()}
        props_b = {k.lower(): str(v).lower() for k, v in b.properties.items()}

        for key, val in props_a.items():
            if key in props_b and val == props_b[key]:
                shared.append(f"{key}:{val}")

        return shared

    @staticmethod
    def _check_attribute_shared(
        a: KnowledgeNode, b: KnowledgeNode, attr: str,
    ) -> bool:
        val_a = str(a.properties.get(attr, "")).lower()
        val_b = str(b.properties.get(attr, "")).lower()
        return bool(val_a and val_b and val_a == val_b)
