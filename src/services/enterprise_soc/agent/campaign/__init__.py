"""
PhishGuard AI – AI Threat Campaign & Correlation Engine
=========================================================
Phase 14: Elevates the platform from incident-centric analysis to
campaign-centric analysis.

Architecture:
  CampaignEngine (orchestrator)
    ├── CampaignBuilder
    │   ├── CampaignIOCCorrelation
    │   ├── InfrastructureClusteringEngine
    │   ├── VictimCorrelationEngine
    │   ├── CampaignClassifier
    │   ├── ActorAttributionEngine
    │   ├── CampaignRiskEngine
    │   ├── CampaignTimelineBuilder
    │   └── CampaignGraphBuilder
    ├── CampaignMemory
    ├── CampaignReportGenerator
    ├── CampaignLearningEngine
    └── CampaignEngine (facade)

Reuses existing systems:
  - InvestigationEngine (Phase 12.2)
  - AIReasoningEngine (Phase 12.3)
  - AIAnalystAgent (Phase 13)
  - IOCRepository (Phase 10)
  - GraphExplorerEngine (Phase 11)
  - IntelligenceTimelineEngine (Phase 11)
"""

from src.services.enterprise_soc.agent.campaign.campaign_engine import (
    CampaignEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_models import (
    ThreatCampaign,
    CampaignIncident,
    CampaignRisk,
    CampaignTimelineEvent,
    CampaignHuntSuggestion,
    InfrastructureCluster,
    ThreatActorAttribution,
    CampaignStatus,
    CorrelationMethod,
    ClusterScore,
    AttributionConfidence,
)
from src.services.enterprise_soc.agent.campaign.campaign_builder import (
    CampaignBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_memory import (
    CampaignMemory,
)
from src.services.enterprise_soc.agent.campaign.campaign_classifier import (
    CampaignClassifier,
)
from src.services.enterprise_soc.agent.campaign.ioc_correlation import (
    CampaignIOCCorrelation,
)
from src.services.enterprise_soc.agent.campaign.infrastructure_clustering import (
    InfrastructureClusteringEngine,
)
from src.services.enterprise_soc.agent.campaign.victim_correlation import (
    VictimCorrelationEngine,
)
from src.services.enterprise_soc.agent.campaign.actor_attribution import (
    ActorAttributionEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_risk import (
    CampaignRiskEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_timeline import (
    CampaignTimelineBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_graph import (
    CampaignGraphBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_report_generator import (
    CampaignReportGenerator,
)
from src.services.enterprise_soc.agent.campaign.campaign_learning import (
    CampaignLearningEngine,
)

__all__ = [
    "CampaignEngine",
    "ThreatCampaign", "CampaignIncident", "CampaignRisk",
    "CampaignTimelineEvent", "CampaignHuntSuggestion",
    "InfrastructureCluster", "ThreatActorAttribution",
    "CampaignStatus", "CorrelationMethod", "ClusterScore",
    "AttributionConfidence",
    "CampaignBuilder", "CampaignMemory", "CampaignClassifier",
    "CampaignIOCCorrelation", "InfrastructureClusteringEngine",
    "VictimCorrelationEngine", "ActorAttributionEngine",
    "CampaignRiskEngine", "CampaignTimelineBuilder",
    "CampaignGraphBuilder", "CampaignReportGenerator",
    "CampaignLearningEngine",
]
