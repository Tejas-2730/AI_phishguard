"""
PhishGuard AI – Threat Hunting Orchestrator
=============================================
Phase 15: Main orchestrator for AI Autonomous Threat Hunting.

Coordinates:
- Cyber Knowledge Graph with entity resolution and relationship inference
- Hunt planning, execution, and scheduling
- Attack, risk, asset, identity, IOC, and campaign prediction
- Persistent threat memory and graph memory
- Knowledge reports and executive summaries
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_graph import (
    CyberKnowledgeGraph,
)
from src.services.enterprise_soc.agent.threat_hunting.entity_resolver import (
    EntityResolver,
    EntityResolutionConfig,
)
from src.services.enterprise_soc.agent.threat_hunting.relationship_builder import (
    RelationshipBuilder,
)
from src.services.enterprise_soc.agent.threat_hunting.relationship_inference import (
    RelationshipInference,
)
from src.services.enterprise_soc.agent.threat_hunting.graph_memory import GraphMemory
from src.services.enterprise_soc.agent.threat_hunting.threat_memory import ThreatMemory
from src.services.enterprise_soc.agent.threat_hunting.hunt_planner import HuntPlanner, HuntPlan
from src.services.enterprise_soc.agent.threat_hunting.hunt_executor import HuntExecutor
from src.services.enterprise_soc.agent.threat_hunting.hunt_scheduler import HuntScheduler
from src.services.enterprise_soc.agent.threat_hunting.hunt_learning import HuntLearning
from src.services.enterprise_soc.agent.threat_hunting.hunt_recommendation import (
    HuntRecommendationEngine,
)
from src.services.enterprise_soc.agent.threat_hunting.attack_prediction import (
    AttackPredictionEngine,
)
from src.services.enterprise_soc.agent.threat_hunting.risk_prediction import (
    RiskPredictionEngine,
)
from src.services.enterprise_soc.agent.threat_hunting.asset_exposure_prediction import (
    AssetExposurePrediction,
)
from src.services.enterprise_soc.agent.threat_hunting.identity_prediction import (
    IdentityPrediction,
)
from src.services.enterprise_soc.agent.threat_hunting.campaign_forecasting import (
    CampaignForecasting,
)
from src.services.enterprise_soc.agent.threat_hunting.ioc_prediction import IOCPrediction
from src.services.enterprise_soc.agent.threat_hunting.knowledge_report_generator import (
    KnowledgeReportGenerator,
)

logger = logging.getLogger(__name__)


class ThreatHuntingOrchestrator:
    """
    Main orchestrator for AI Autonomous Threat Hunting & Cyber Knowledge Graph.

    Coordinates all subsystems and provides a unified API for:
    - Knowledge graph operations (add entities, query, visualize)
    - Threat hunting (plan, execute, schedule)
    - Predictions (attack, risk, asset, identity, IOC, campaign)
    - Memory (threat patterns, graph snapshots)
    - Reports and executive summaries
    """

    def __init__(
        self,
        ioc_repository: Any = None,
        campaign_engine: Any = None,
        connector_registry: Any = None,
        threat_intel: Any = None,
        analyst_agent: Any = None,
    ) -> None:
        # Initialize subsystems
        self.knowledge_graph = CyberKnowledgeGraph()
        self.threat_memory = ThreatMemory()

        self.entity_resolver = EntityResolver(
            knowledge_graph=self.knowledge_graph,
        )
        self.relationship_builder = RelationshipBuilder(
            knowledge_graph=self.knowledge_graph,
        )
        self.relationship_inference = RelationshipInference(
            knowledge_graph=self.knowledge_graph,
        )

        self.graph_memory = GraphMemory(
            knowledge_graph=self.knowledge_graph,
        )

        self.hunt_planner = HuntPlanner(
            campaign_engine=campaign_engine,
            ioc_repository=ioc_repository,
            threat_intel=threat_intel,
            threat_memory=self.threat_memory,
            analyst_agent=analyst_agent,
        )
        self.hunt_executor = HuntExecutor(
            ioc_repository=ioc_repository,
            knowledge_graph=self.knowledge_graph,
            campaign_engine=campaign_engine,
            connector_registry=connector_registry,
            threat_intel=threat_intel,
        )
        self.hunt_scheduler = HuntScheduler(
            hunt_executor=self.hunt_executor,
        )
        self.hunt_learning = HuntLearning(
            threat_memory=self.threat_memory,
        )
        self.hunt_recommendation_engine = HuntRecommendationEngine(
            campaign_engine=campaign_engine,
            threat_memory=self.threat_memory,
            ioc_repo=ioc_repository,
            knowledge_graph=self.knowledge_graph,
        )

        self.attack_prediction = AttackPredictionEngine(
            campaign_engine=campaign_engine,
            threat_memory=self.threat_memory,
        )
        self.risk_prediction = RiskPredictionEngine(
            knowledge_graph=self.knowledge_graph,
            campaign_engine=campaign_engine,
        )
        self.asset_exposure = AssetExposurePrediction(
            knowledge_graph=self.knowledge_graph,
        )
        self.identity_prediction = IdentityPrediction(
            knowledge_graph=self.knowledge_graph,
        )
        self.campaign_forecasting = CampaignForecasting(
            campaign_engine=campaign_engine,
            knowledge_graph=self.knowledge_graph,
            threat_memory=self.threat_memory,
        )
        self.ioc_prediction = IOCPrediction(
            ioc_repository=ioc_repository,
            knowledge_graph=self.knowledge_graph,
            campaign_engine=campaign_engine,
        )

        self.report_generator = KnowledgeReportGenerator(
            knowledge_graph=self.knowledge_graph,
            graph_memory=self.graph_memory,
            threat_memory=self.threat_memory,
            hunt_scheduler=self.hunt_scheduler,
            hunt_learning=self.hunt_learning,
        )

        self._initialized = True
        logger.info("ThreatHuntingOrchestrator initialized")

    # ── Knowledge Graph Operations ──────────────────────────────────────────

    def add_entity(
        self,
        entity_type: str,
        name: str,
        label: str = "",
        properties: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        source: str = "",
        confidence: float = 1.0,
        risk_score: float = 0.0,
    ) -> Optional[Dict[str, Any]]:
        """Add an entity to the knowledge graph."""
        try:
            from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import SOCKnowledgeType
            etype = SOCKnowledgeType(entity_type)
            node = self.knowledge_graph.add_node(
                entity_type=etype,
                name=name,
                label=label,
                properties=properties,
                tags=tags,
                source=source,
                confidence=confidence,
                risk_score=risk_score,
            )
            return node.to_dict() if node else None
        except Exception as e:
            logger.error("Failed to add entity: %s", e)
            return None

    def query_knowledge_graph(
        self,
        entity_type: Optional[str] = None,
        query: str = "",
        tags: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Query the knowledge graph."""
        try:
            from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import SOCKnowledgeType
            etype = SOCKnowledgeType(entity_type) if entity_type else None
            nodes = self.knowledge_graph.search_nodes(
                query=query,
                entity_type=etype,
                tags=tags,
            )
            return {
                "total": len(nodes),
                "nodes": [n.to_dict() for n in nodes],
            }
        except Exception as e:
            logger.error("Knowledge graph query failed: %s", e)
            return {"total": 0, "nodes": [], "error": str(e)}

    def get_knowledge_graph_visualization(self) -> Dict[str, Any]:
        """Get the knowledge graph for frontend visualization."""
        if self.knowledge_graph:
            return self.knowledge_graph.to_visualization()
        return {"nodes": [], "edges": [], "metadata": {}}

    def get_knowledge_graph_stats(self) -> Dict[str, Any]:
        """Get knowledge graph statistics."""
        if self.knowledge_graph:
            return self.knowledge_graph.get_stats()
        return {}

    # ── Entity Resolution ───────────────────────────────────────────────────

    def resolve_duplicates(self, entity_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """Resolve duplicate entities in the knowledge graph."""
        from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import SOCKnowledgeType
        etype = SOCKnowledgeType(entity_type) if entity_type else None
        results = self.entity_resolver.resolve_all(entity_type=etype)
        return [r.to_dict() for r in results] if results and hasattr(results[0], 'to_dict') else []

    # ── Threat Hunting ──────────────────────────────────────────────────────

    def plan_hunt(self, comprehensive: bool = True) -> Dict[str, Any]:
        """Generate a threat hunting plan."""
        if comprehensive:
            plan = self.hunt_planner.create_comprehensive_plan()
        else:
            plan = self.hunt_planner.plan_from_campaigns()
        return plan.to_dict()

    def execute_hunt(self, plan_id: str = "") -> List[Dict[str, Any]]:
        """Execute a threat hunting plan."""
        recommendations = self.hunt_recommendation_engine.generate_recommendations()
        results = self.hunt_executor.execute_batch(recommendations)

        # Record in learning
        for r in results:
            self.hunt_learning.record_hunt_result(r)

        return [r.to_dict() for r in results]

    def get_hunt_results(self) -> List[Dict[str, Any]]:
        """Get recent hunt execution results."""
        return self.hunt_learning.get_effectiveness_report().get("total_hunts_executed", 0)

    def schedule_hunt(self, interval_minutes: int = 240) -> Dict[str, Any]:
        """Schedule periodic autonomous hunts."""
        plan = self.hunt_planner.create_comprehensive_plan()
        scheduled = self.hunt_scheduler.schedule_plan(plan, interval_minutes)
        return scheduled.to_dict()

    def get_scheduled_hunts(self) -> List[Dict[str, Any]]:
        return [h.to_dict() for h in self.hunt_scheduler.get_scheduled_hunts()]

    def get_hunt_recommendations(self) -> List[Dict[str, Any]]:
        recs = self.hunt_recommendation_engine.generate_recommendations()
        return [r.to_dict() for r in recs]

    # ── Predictions ─────────────────────────────────────────────────────────

    def predict_attacks(self, techniques: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Predict likely next attack techniques."""
        predictions = self.attack_prediction.predict_next_techniques(
            techniques or ["T1566"],
        )
        predictions.extend(self.attack_prediction.predict_persistence())
        predictions.extend(self.attack_prediction.predict_exfiltration())
        return [p.to_dict() for p in predictions]

    def predict_risks(self) -> List[Dict[str, Any]]:
        """Predict security risks."""
        predictions = self.risk_prediction.predict_vulnerable_assets()
        predictions.extend(self.risk_prediction.predict_high_risk_identities())
        return [p.to_dict() for p in predictions]

    def predict_identity_threats(self) -> List[Dict[str, Any]]:
        """Predict identity-based threats."""
        predictions = self.identity_prediction.predict_compromised_identities()
        predictions.extend(self.identity_prediction.predict_privilege_escalation())
        return [p.to_dict() for p in predictions]

    def predict_iocs(self) -> List[Dict[str, Any]]:
        """Predict future IOCs."""
        predictions = self.ioc_prediction.predict_likely_domains()
        predictions.extend(self.ioc_prediction.predict_likely_ips())
        return [p.to_dict() for p in predictions]

    def forecast_campaigns(self) -> List[Dict[str, Any]]:
        """Forecast campaign evolution."""
        predictions = self.campaign_forecasting.forecast_campaign_growth()
        predictions.extend(self.campaign_forecasting.forecast_campaign_lifetime())
        return [p.to_dict() for p in predictions]

    # ── Reports ─────────────────────────────────────────────────────────────

    def generate_executive_summary(self) -> Dict[str, Any]:
        return self.report_generator.generate_executive_summary()

    def generate_threat_graph_report(self) -> Dict[str, Any]:
        return self.report_generator.generate_threat_graph_report()

    def generate_threat_memory_report(self) -> Dict[str, Any]:
        return self.report_generator.generate_threat_memory_report()
