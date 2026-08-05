"""
PhishGuard AI – Attack Path Reconstructor
===========================================
Phase 12.2: Reconstruct attack paths from IOC relationships.

Builds attack graphs using existing GraphExplorer and IOC correlation
data to trace the progression of an attack:

  Phishing Email → Malicious URL → Domain → IP → Hosting → Threat Actor

Uses existing graph and correlation logic — does NOT duplicate it.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.investigation.investigation_models import (
    AttackPathNode,
    EvidenceItem,
    EvidenceSource,
)

logger = logging.getLogger(__name__)

# Attack chain ordering: defines the expected progression of entities
ATTACK_CHAIN_ORDER = [
    "email",
    "url",
    "domain",
    "ipv4",
    "ipv6",
    "asn",
    "registrar",
    "hosting_provider",
    "certificate",
    "threat_actor",
    "campaign",
]

# IOC type to attack stage mapping
IOC_TYPE_TO_STAGE = {
    "email": "initial_access",
    "url": "initial_access",
    "domain": "command_and_control",
    "ipv4": "infrastructure",
    "ipv6": "infrastructure",
    "asn": "infrastructure",
    "registrar": "infrastructure",
    "hosting_provider": "infrastructure",
    "certificate": "infrastructure",
    "md5": "payload_delivery",
    "sha1": "payload_delivery",
    "sha256": "payload_delivery",
    "threat_actor": "attribution",
    "campaign": "attribution",
}


class AttackPathReconstructor:
    """
    Attack Path Reconstructor — builds attack graphs from IOC data.

    Uses GraphExplorer for graph traversal and IOCRepository for
    entity relationships. Does NOT reimplement graph logic.

    Output: Ordered list of AttackPathNode from initial access → attribution.
    """

    def __init__(
        self,
        graph_explorer: Any = None,
        ioc_repo: Any = None,
    ) -> None:
        self._graph_explorer = graph_explorer
        self._ioc_repo = ioc_repo
        logger.info("AttackPathReconstructor initialized")

    # ══════════════════════════════════════════════════════════════
    #  MAIN RECONSTRUCTION
    # ══════════════════════════════════════════════════════════════

    def reconstruct(
        self,
        domain: str = "",
        ioc_value: str = "",
        evidence: Optional[List[EvidenceItem]] = None,
    ) -> List[AttackPathNode]:
        """
        Reconstruct the attack path for a given domain or IOC value.

        1. Collect all related entities from evidence and IOC repo
        2. Order entities by attack chain
        3. Build hierarchical AttackPathNode tree
        4. Return ordered path

        Args:
            domain: Primary domain to trace
            ioc_value: Alternative IOC value to trace
            evidence: Already collected evidence items to enrich from

        Returns:
            Ordered list of AttackPathNode from initial to final stage
        """
        search_value = domain or ioc_value
        if not search_value:
            return []

        # Step 1: Collect related entities from IOC repo
        entities = self._collect_related_entities(search_value)

        # Step 2: Enrich with evidence data
        if evidence:
            entities = self._enrich_from_evidence(entities, evidence)

        # Step 3: Order by attack chain
        ordered_entities = self._order_by_attack_chain(entities)

        # Step 4: Build hierarchical nodes
        path = self._build_path_nodes(ordered_entities)

        logger.info(
            "Attack path reconstructed: %s → %d nodes",
            search_value, len(path),
        )

        return path

    # ══════════════════════════════════════════════════════════════
    #  ENTITY COLLECTION
    # ══════════════════════════════════════════════════════════════

    def _collect_related_entities(self, search_value: str) -> List[Dict[str, Any]]:
        """Collect all related entities from IOC Repository."""
        entities: List[Dict[str, Any]] = []
        if not self._ioc_repo:
            return entities

        try:
            from src.services.enterprise_soc.ioc_repository import IOCType

            # Search for the value in IOC repository
            iocs = self._ioc_repo.search_iocs(query=search_value, page_size=50)

            seen_types: Dict[str, int] = {}

            for ioc in iocs:
                ioc_type_key = ioc.ioc_type.value

                # Only include top N of each type for depth control
                seen_types[ioc_type_key] = seen_types.get(ioc_type_key, 0) + 1
                if seen_types[ioc_type_key] > 3:
                    continue

                entity = {
                    "entity_id": ioc.id,
                    "entity_type": ioc.ioc_type.value,
                    "entity_value": ioc.value,
                    "confidence": ioc.confidence,
                    "severity": ioc.severity.value,
                    "stage": IOC_TYPE_TO_STAGE.get(ioc.ioc_type.value, "unknown"),
                    "metadata": {
                        "first_seen": ioc.first_seen,
                        "last_seen": ioc.last_seen,
                        "times_observed": ioc.times_observed,
                        "tags": ioc.tags,
                        "related_campaigns": ioc.related_campaigns,
                        "related_threat_actors": ioc.related_threat_actors,
                    },
                }
                entities.append(entity)

                # Add related campaigns
                for campaign_id in ioc.related_campaigns:
                    entities.append({
                        "entity_id": f"campaign_{campaign_id}",
                        "entity_type": "campaign",
                        "entity_value": f"Campaign {campaign_id[:8]}",
                        "confidence": ioc.confidence * 0.7,
                        "severity": ioc.severity.value,
                        "stage": "attribution",
                        "metadata": {"campaign_id": campaign_id},
                    })

                # Add related threat actors
                for actor_id in ioc.related_threat_actors:
                    entities.append({
                        "entity_id": f"actor_{actor_id}",
                        "entity_type": "threat_actor",
                        "entity_value": f"Threat Actor {actor_id[:8]}",
                        "confidence": ioc.confidence * 0.6,
                        "severity": ioc.severity.value,
                        "stage": "attribution",
                        "metadata": {"actor_id": actor_id},
                    })

        except Exception as e:
            logger.debug("Entity collection error: %s", e)

        return entities

    # ══════════════════════════════════════════════════════════════
    #  EVIDENCE ENRICHMENT
    # ══════════════════════════════════════════════════════════════

    def _enrich_from_evidence(
        self,
        entities: List[Dict[str, Any]],
        evidence: List[EvidenceItem],
    ) -> List[Dict[str, Any]]:
        """Enrich entity data with evidence from the collection phase."""
        entity_map: Dict[str, Dict[str, Any]] = {}

        for entity in entities:
            key = f"{entity['entity_type']}:{entity['entity_value']}"
            entity_map[key] = entity

        for ev in evidence:
            if ev.evidence_type == "related_infrastructure":
                value = ev.data.get("value", "")
                ioc_type = ev.data.get("ioc_type", "")
                key = f"{ioc_type}:{value}"
                if key not in entity_map:
                    entity_map[key] = {
                        "entity_id": ev.data.get("ioc_id", ""),
                        "entity_type": ioc_type,
                        "entity_value": value,
                        "confidence": ev.confidence,
                        "severity": ev.data.get("severity", "medium"),
                        "stage": IOC_TYPE_TO_STAGE.get(ioc_type, "unknown"),
                        "metadata": {},
                    }

        return list(entity_map.values())

    # ══════════════════════════════════════════════════════════════
    #  ATTACK CHAIN ORDERING
    # ══════════════════════════════════════════════════════════════

    def _order_by_attack_chain(
        self,
        entities: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Order entities by their position in the attack chain."""
        def sort_key(entity: Dict[str, Any]) -> int:
            etype = entity.get("entity_type", "")
            try:
                return ATTACK_CHAIN_ORDER.index(etype)
            except ValueError:
                return len(ATTACK_CHAIN_ORDER) + 1

        # Deduplicate by (entity_type, entity_value)
        seen: set = set()
        unique_entities: List[Dict[str, Any]] = []
        for entity in entities:
            key = (entity["entity_type"], entity["entity_value"])
            if key not in seen:
                seen.add(key)
                unique_entities.append(entity)

        unique_entities.sort(key=sort_key)
        return unique_entities

    # ══════════════════════════════════════════════════════════════
    #  PATH NODE BUILDING
    # ══════════════════════════════════════════════════════════════

    def _build_path_nodes(
        self,
        ordered_entities: List[Dict[str, Any]],
    ) -> List[AttackPathNode]:
        """Build hierarchical AttackPathNode tree from ordered entities."""
        if not ordered_entities:
            return []

        # Build the chain: each node points to the next
        nodes: List[AttackPathNode] = []
        for entity in ordered_entities:
            node = AttackPathNode(
                entity_id=entity.get("entity_id", ""),
                entity_type=entity.get("entity_type", ""),
                entity_value=entity.get("entity_value", ""),
                confidence=entity.get("confidence", 0.5),
                severity=entity.get("severity", "medium"),
                metadata=entity.get("metadata", {}),
            )
            nodes.append(node)

        # Link nodes in chain order (each node has the next as a child)
        for i in range(len(nodes) - 1):
            nodes[i].children = [nodes[i + 1]]

        return nodes

    # ══════════════════════════════════════════════════════════════
    #  GRAPH EXPLORER INTEGRATION
    # ══════════════════════════════════════════════════════════════

    def get_graph_view(
        self,
        domain: str = "",
        ioc_value: str = "",
        depth: int = 2,
    ) -> Dict[str, Any]:
        """
        Get a graph visualization-friendly view of the attack path.

        Uses GraphExplorer if available, otherwise builds from IOC data.

        Returns:
            Dict with 'nodes' and 'edges' lists for frontend visualization.
        """
        if self._graph_explorer:
            try:
                from src.services.enterprise_soc.graph_explorer import ExplorerQuery, GraphLayout

                search_value = domain or ioc_value
                query = ExplorerQuery(
                    graph_type="infrastructure",
                    center_entity_id=search_value,
                    depth=depth,
                    max_nodes=100,
                    layout=GraphLayout.HIERARCHICAL,
                )
                result = self._graph_explorer.explore(query)
                return {
                    "nodes": result.nodes,
                    "edges": result.edges,
                    "node_count": result.node_count,
                    "edge_count": result.edge_count,
                    "layout": "hierarchical",
                }
            except Exception as e:
                logger.debug("Graph explorer integration error: %s", e)

        # Fallback: build simple graph from attack path
        path = self.reconstruct(domain=domain, ioc_value=ioc_value)
        nodes = []
        edges = []

        for i, node in enumerate(path):
            nodes.append({
                "id": node.entity_id or f"node_{i}",
                "label": node.entity_value[:60],
                "type": node.entity_type,
                "severity": node.severity,
                "confidence": node.confidence,
                "stage": IOC_TYPE_TO_STAGE.get(node.entity_type, "unknown"),
            })
            if i > 0:
                edges.append({
                    "source": nodes[i - 1]["id"],
                    "target": nodes[i]["id"],
                    "type": "leads_to",
                    "label": "Leads To",
                })

        return {
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "layout": "hierarchical",
        }

    # ══════════════════════════════════════════════════════════════
    #  HELPER: Summarize attack path
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def summarize_attack_path(path: List[AttackPathNode]) -> str:
        """Generate a human-readable summary of the attack path."""
        if not path:
            return "No attack path identified"

        stages = []
        for node in path:
            stage = IOC_TYPE_TO_STAGE.get(node.entity_type, "unknown")
            label = f"{node.entity_value[:40]} ({node.entity_type})"
            stages.append(f"[{stage}] {label}")

        return " → ".join(stages)
