"""
PhishGuard AI – AI Autonomous Threat Hunting & Cyber Knowledge Graph
======================================================================
Phase 15: Elevates the platform from reactive to proactive to predictive SOC.

Provides:
- Cyber Knowledge Graph with entity resolution and relationship inference
- Autonomous threat hunting with planning, execution, and scheduling
- Attack, risk, asset, identity, IOC, and campaign prediction
- Persistent threat memory and graph memory
- Knowledge reports and executive summaries
"""

from __future__ import annotations

# ── Models ────────────────────────────────────────────────────────────────────
from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
    KnowledgeSubgraph,
    EntityResolutionResult,
    RelationshipDiscoveryResult,
    ThreatHuntRecommendation,
    ThreatPrediction,
    HuntResult,
)

# ── Knowledge Graph ───────────────────────────────────────────────────────────
from src.services.enterprise_soc.agent.threat_hunting.knowledge_graph import (
    CyberKnowledgeGraph,
)

# ── Entity Resolution & Relationships ─────────────────────────────────────────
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

# ── Memory ────────────────────────────────────────────────────────────────────
from src.services.enterprise_soc.agent.threat_hunting.graph_memory import (
    GraphMemory,
    GraphSnapshot,
)
from src.services.enterprise_soc.agent.threat_hunting.threat_memory import (
    ThreatMemory,
    ThreatMemoryEntry,
)

# ── Hunting ───────────────────────────────────────────────────────────────────
from src.services.enterprise_soc.agent.threat_hunting.hunt_engine import (
    ThreatHuntingOrchestrator,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_planner import (
    HuntPlanner,
    HuntPlan,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_executor import (
    HuntExecutor,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_scheduler import (
    HuntScheduler,
    ScheduledHunt,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_learning import (
    HuntLearning,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_recommendation import (
    HuntRecommendationEngine,
)

# ── Prediction ────────────────────────────────────────────────────────────────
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
from src.services.enterprise_soc.agent.threat_hunting.ioc_prediction import (
    IOCPrediction,
)

# ── Reports ───────────────────────────────────────────────────────────────────
from src.services.enterprise_soc.agent.threat_hunting.knowledge_report_generator import (
    KnowledgeReportGenerator,
)

# ── Hunt Engine ───────────────────────────────────────────────────────────────

__all__ = [
    # Models
    "SOCKnowledgeType",
    "SOCKnowledgeRelation",
    "KnowledgeNode",
    "KnowledgeRelationship",
    "KnowledgeSubgraph",
    "EntityResolutionResult",
    "RelationshipDiscoveryResult",
    "ThreatHuntRecommendation",
    "ThreatPrediction",
    "HuntResult",
    # Knowledge Graph
    "CyberKnowledgeGraph",
    # Entity Resolution
    "EntityResolver",
    "EntityResolutionConfig",
    "RelationshipBuilder",
    "RelationshipInference",
    # Memory
    "GraphMemory",
    "GraphSnapshot",
    "ThreatMemory",
    "ThreatMemoryEntry",
    # Hunting
    "ThreatHuntingOrchestrator",
    "HuntPlanner",
    "HuntPlan",
    "HuntExecutor",
    "HuntScheduler",
    "ScheduledHunt",
    "HuntLearning",
    "HuntRecommendationEngine",
    # Prediction
    "AttackPredictionEngine",
    "RiskPredictionEngine",
    "AssetExposurePrediction",
    "IdentityPrediction",
    "CampaignForecasting",
    "IOCPrediction",
    # Reports
    "KnowledgeReportGenerator",
]
