"""
PhishGuard AI – Relationship Inference
=========================================
Phase 15: Infer implicit relationships between knowledge graph entities.

Discovers indirect relationships through transitive inference,
shared infrastructure, common threat actors, and pattern matching.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set, Tuple

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
)

logger = logging.getLogger(__name__)


class RelationshipInference:
    """
    Discovers implicit relationships in the knowledge graph.

    Inference types:
    - Transitive: A -> B, B -> C implies A -> C
    - Shared infrastructure: nodes sharing IP/ASN/certificate
    - Co-occurrence: nodes appearing in same incidents/campaigns
    - Pattern-based: similar TTPs, malware families, behaviors
    """

    def __init__(self, knowledge_graph: Any = None) -> None:
        self.knowledge_graph = knowledge_graph
        self._inference_rules: List[Any] = []

    def infer_transitive_relationships(self, max_depth: int = 3) -> List[KnowledgeRelationship]:
        """Infer transitive relationships (A->B, B->C => A->C)."""
        inferred: List[KnowledgeRelationship] = []
        if not self.knowledge_graph:
            return inferred

        transitivity_map: Dict[SOCKnowledgeRelation, SOCKnowledgeRelation] = {
            SOCKnowledgeRelation.ATTRIBUTED_TO: SOCKnowledgeRelation.ASSOCIATED_WITH,
            SOCKnowledgeRelation.PART_OF_CAMPAIGN: SOCKnowledgeRelation.CORRELATED_WITH,
            SOCKnowledgeRelation.RESOLVES_TO: SOCKnowledgeRelation.COMMUNICATES_WITH,
            SOCKnowledgeRelation.CONTAINS: SOCKnowledgeRelation.PART_OF,
            SOCKnowledgeRelation.INSTALLED_ON: SOCKnowledgeRelation.OBSERVED_ON,
        }

        all_rels = self.knowledge_graph.get_all_relationships()

        for rel_type, inferred_type in transitivity_map.items():
            rels = [r for r in all_rels if r.relation_type == rel_type]
            for i in range(len(rels)):
                for j in range(len(rels)):
                    if i == j:
                        continue
                    if rels[i].target_id == rels[j].source_id:
                        existing = self.knowledge_graph.add_relationship(
                            source_id=rels[i].source_id,
                            target_id=rels[j].target_id,
                            relation_type=inferred_type,
                            weight=min(rels[i].weight * rels[j].weight, 1.0),
                            confidence=min(rels[i].confidence, rels[j].confidence) * 0.8,
                            automatic=True,
                        )
                        if existing and existing.times_observed == 1:
                            inferred.append(existing)

        return inferred

    def infer_infrastructure_relationships(self) -> List[KnowledgeRelationship]:
        """Infer relationships through shared infrastructure."""
        inferred: List[KnowledgeRelationship] = []
        if not self.knowledge_graph:
            return inferred

        nodes = self.knowledge_graph.get_all_nodes()
        infra_types = {
            SOCKnowledgeType.IPV4, SOCKnowledgeType.IPV6, SOCKnowledgeType.ASN,
            SOCKnowledgeType.CERTIFICATE, SOCKnowledgeType.REGISTRAR,
            SOCKnowledgeType.HOSTING_PROVIDER, SOCKnowledgeType.DOMAIN,
        }

        infra_nodes = [n for n in nodes if n.entity_type in infra_types]
        other_nodes = [n for n in nodes if n.entity_type not in infra_types]

        for infra in infra_nodes:
            connected: List[str] = []
            for rel in self.knowledge_graph.get_relationships_for_node(infra.id):
                for nid in (rel.source_id, rel.target_id):
                    if nid != infra.id and nid not in connected:
                        connected.append(nid)

            if len(connected) >= 2:
                for i in range(len(connected)):
                    for j in range(i + 1, len(connected)):
                        rel = self.knowledge_graph.add_relationship(
                            source_id=connected[i],
                            target_id=connected[j],
                            relation_type=SOCKnowledgeRelation.SHARES_INFRASTRUCTURE,
                            weight=0.6,
                            properties={
                                "shared_infrastructure": infra.name,
                                "infrastructure_type": infra.entity_type.value,
                            },
                            confidence=0.6,
                            automatic=True,
                        )
                        if rel and rel.times_observed == 1:
                            inferred.append(rel)

        return inferred

    def infer_co_occurrence_relationships(self) -> List[KnowledgeRelationship]:
        """Infer relationships from co-occurrence in incidents, alerts, campaigns."""
        inferred: List[KnowledgeRelationship] = []
        if not self.knowledge_graph:
            return inferred

        nodes = self.knowledge_graph.get_all_nodes()
        incident_nodes = [
            n for n in nodes
            if n.entity_type in (SOCKnowledgeType.INCIDENT, SOCKnowledgeType.CASE, SOCKnowledgeType.INVESTIGATION)
        ]

        for incident in incident_nodes:
            related = self.knowledge_graph.get_relationships_for_node(incident.id)
            entity_ids: Set[str] = set()
            for rel in related:
                for nid in (rel.source_id, rel.target_id):
                    if nid != incident.id:
                        entity_ids.add(nid)

            eid_list = list(entity_ids)
            for i in range(len(eid_list)):
                for j in range(i + 1, len(eid_list)):
                    rel = self.knowledge_graph.add_relationship(
                        source_id=eid_list[i],
                        target_id=eid_list[j],
                        relation_type=SOCKnowledgeRelation.CORRELATED_WITH,
                        weight=0.5,
                        properties={
                            "co_occurrence_source": incident.name,
                            "source_id": incident.id,
                        },
                        confidence=0.5,
                        automatic=True,
                    )
                    if rel and rel.times_observed == 1:
                        inferred.append(rel)

        return inferred

    def add_inference_rule(self, rule: Any) -> None:
        """Register a custom inference rule."""
        self._inference_rules.append(rule)

    def run_inference(self) -> Dict[str, int]:
        """Run all inference methods and return counts."""
        results: Dict[str, int] = {}

        transitive = self.infer_transitive_relationships()
        results["transitive"] = len(transitive)

        infrastructure = self.infer_infrastructure_relationships()
        results["infrastructure"] = len(infrastructure)

        co_occurrence = self.infer_co_occurrence_relationships()
        results["co_occurrence"] = len(co_occurrence)

        for rule in self._inference_rules:
            try:
                count = rule(self.knowledge_graph)
                results[rule.__name__] = count or 0
            except Exception as e:
                logger.error("Inference rule failed: %s", e)

        return results
