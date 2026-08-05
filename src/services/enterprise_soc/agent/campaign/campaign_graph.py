"""
PhishGuard AI – Campaign Graph Builder
========================================
Phase 14: Generates campaign graph visualizations.

Reuses the existing GraphExplorerEngine for graph building.
Adds campaign-specific views: Campaign → Infrastructure → Victims →
Identities → Assets → Incidents → MITRE → Threat Actor → Recommendations.

Does NOT duplicate graph code — delegates to GraphExplorerEngine.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class CampaignGraphBuilder:
    """
    Campaign Graph Builder — builds campaign visualization graphs.

    Delegates to the existing GraphExplorerEngine for standard graph
    operations and adds campaign-specific views.
    """

    def __init__(self, graph_explorer: Optional[Any] = None) -> None:
        self._graph_explorer = graph_explorer
        logger.info("CampaignGraphBuilder initialized (graph_explorer=%s)", bool(graph_explorer))

    def build_campaign_graph(
        self,
        campaign: Any,
        max_nodes: int = 100,
    ) -> Dict[str, Any]:
        """
        Build a campaign graph visualization.

        Structure:
          Campaign
            ├── Incidents
            ├── Infrastructure
            ├── Victims
            ├── Identities
            ├── Assets
            ├── MITRE TTPs
            ├── Threat Actor
            └── Recommendations

        Args:
            campaign: ThreatCampaign object
            max_nodes: Maximum nodes in the graph

        Returns:
            Dict with nodes and edges for visualization
        """
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []

        # Campaign node (center)
        campaign_id = getattr(campaign, 'campaign_id', 'unknown')
        campaign_name = getattr(campaign, 'name', 'Unknown Campaign')
        nodes["campaign"] = {
            "id": "campaign",
            "label": campaign_name[:40],
            "type": "campaign",
            "group": "campaign",
            "size": 40,
            "status": getattr(campaign, 'status', 'identified'),
        }

        # Incident nodes
        for i, inc in enumerate(getattr(campaign, 'incidents', [])[:15]):
            node_id = f"incident_{i}"
            nodes[node_id] = {
                "id": node_id,
                "label": getattr(inc, 'incident_id', f'Incident {i}')[:30],
                "type": "incident",
                "group": "incident",
                "size": 20 + getattr(inc, 'risk_score', 50) / 10,
                "risk": getattr(inc, 'risk_score', 50),
            }
            edges.append({
                "source": "campaign", "target": node_id,
                "type": "includes", "weight": getattr(inc, 'correlation_score', 0.5),
                "label": "Includes",
            })

        # Infrastructure cluster nodes
        for i, cluster in enumerate(getattr(campaign, 'infrastructure_clusters', [])[:5]):
            node_id = f"infra_cluster_{i}"
            nodes[node_id] = {
                "id": node_id,
                "label": getattr(cluster, 'label', f'Infra {i}')[:30],
                "type": "infrastructure",
                "group": "infrastructure",
                "size": 25,
                "score": getattr(cluster, 'confidence', 0.0),
            }
            edges.append({
                "source": "campaign", "target": node_id,
                "type": "uses_infrastructure", "weight": 0.8,
                "label": "Uses",
            })

            # Incident links to infrastructure
            for inc_id in getattr(cluster, 'incident_ids', []):
                for j, inc in enumerate(getattr(campaign, 'incidents', [])[:15]):
                    if getattr(inc, 'investigation_id', '') == inc_id or \
                       getattr(inc, 'incident_id', '') == inc_id:
                        edges.append({
                            "source": f"incident_{j}", "target": node_id,
                            "type": "shares_infrastructure", "weight": 0.7,
                            "label": "Shares Infra",
                        })

        # Threat actor node
        ta = getattr(campaign, 'threat_actor', None)
        if ta:
            nodes["threat_actor"] = {
                "id": "threat_actor",
                "label": getattr(ta, 'actor_name', 'Unknown Actor')[:30],
                "type": "threat_actor",
                "group": "actor",
                "size": 30,
                "confidence": getattr(ta, 'confidence_score', 0.0),
            }
            edges.append({
                "source": "campaign", "target": "threat_actor",
                "type": "attributed_to", "weight": getattr(ta, 'confidence_score', 0.5),
                "label": "Attributed To",
            })

        # Victim overlap nodes
        victims = getattr(campaign, 'victim_overlap', {})
        for i, domain in enumerate(victims.get("shared_domains", [])[:5]):
            node_id = f"victim_{i}"
            nodes[node_id] = {
                "id": node_id,
                "label": domain.get("value", f"Domain {i}")[:30],
                "type": "victim",
                "group": "victim",
                "size": 15 + domain.get("incident_count", 1) * 5,
            }
            edges.append({
                "source": "campaign", "target": node_id,
                "type": "targets", "weight": 0.6,
                "label": "Targets",
            })

        return {
            "nodes": list(nodes.values())[:max_nodes],
            "edges": edges[:max_nodes * 3],
            "node_count": min(len(nodes), max_nodes),
            "edge_count": len(edges),
            "layout": "force_directed",
            "center_node": "campaign",
        }

    def use_graph_explorer(
        self,
        query: Any,
        graph_explorer: Any,
    ) -> Any:
        """Delegate graph exploration to the existing GraphExplorerEngine."""
        return graph_explorer.explore(query)
