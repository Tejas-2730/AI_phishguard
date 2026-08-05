"""
PhishGuard AI – Global Threat Intelligence Platform
=====================================================
Phase 9: Transforms PhishGuard from a Historical Intelligence System
into a complete Cyber Threat Intelligence Platform.

Builds on Phases 1-8. Every component is additive.
Integrates with the existing Knowledge Graph, Trust Engine,
Intelligence Fusion Engine, and Historical Intelligence System.

Capabilities:
  - Global Intelligence Graph with 50+ entity types
  - Emergent Threat Actor profiling
  - Infrastructure Fingerprinting
  - Attack Lifecycle modeling
  - Automatic Threat Clustering
  - Attack Attribution with uncertainty
  - MITRE ATT&CK / CAPEC / CWE mapping
  - Analyst Workbench for investigations
  - Global Correlation Engine
  - Evidence-backed Intelligence Recommendations
  - Enterprise Threat Reporting
"""

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntity,
    GlobalRelation,
    GlobalEntityType,
    GlobalRelationType,
)
from src.services.global_threat_intelligence.threat_actor_model import (
    ThreatActorEngine,
    ThreatActor,
    ActorAttribute,
    ActorRelationship,
)
from src.services.global_threat_intelligence.infrastructure_fingerprinting import (
    InfrastructureFingerprintEngine,
    InfrastructureFingerprint,
    FingerprintComponent,
)
from src.services.global_threat_intelligence.attack_lifecycle import (
    AttackLifecycleEngine,
    AttackLifecycle,
    LifecycleStage,
)
from src.services.global_threat_intelligence.threat_clustering import (
    ThreatClusteringEngine,
    ThreatCluster,
    ClusterMember,
)
from src.services.global_threat_intelligence.attack_attribution import (
    AttackAttributionEngine,
    AttributionResult,
    AttributionHypothesis,
)
from src.services.global_threat_intelligence.ttp_mapping import (
    TTPMappingEngine,
    TTPReference,
    KillChainPhase,
    MITRETechnique,
)
from src.services.global_threat_intelligence.analyst_workbench import (
    AnalystWorkbenchEngine,
    InvestigationReport,
    IntelligenceSummary,
)
from src.services.global_threat_intelligence.global_correlation import (
    GlobalCorrelationEngine,
    CorrelationResult,
    CorrelationMatch,
)
from src.services.global_threat_intelligence.recommendation_engine import (
    IntelligenceRecommendationEngine,
    IntelligenceRecommendation,
    RecommendationPriority,
)
from src.services.global_threat_intelligence.investigation_api import (
    InvestigationAPIService,
    InvestigationQuery,
    InvestigationResult,
)
from src.services.global_threat_intelligence.threat_viz import (
    ThreatVisualizationEngine,
    ThreatGraphViz,
    ThreatActorNetworkViz,
    ClusterExplorerViz,
)
from src.services.global_threat_intelligence.threat_performance import (
    ThreatPerformanceEngine,
    ThreatCacheManager,
    IncrementalIndex,
)
from src.services.global_threat_intelligence.threat_security import (
    ThreatSecurityEngine,
    IntegrityCheck,
    AuditEntry,
)
from src.services.global_threat_intelligence.threat_reporting import (
    ThreatReportingEngine,
    ThreatIntelligenceReport,
    ExecutiveReport,
    SOCInvestigationReport,
)
from src.services.global_threat_intelligence.orchestrator import (
    GlobalThreatIntelligenceService,
)

__all__ = [
    "GlobalIntelligenceGraph",
    "GlobalEntity",
    "GlobalRelation",
    "GlobalEntityType",
    "GlobalRelationType",
    "ThreatActorEngine",
    "ThreatActor",
    "ActorAttribute",
    "ActorRelationship",
    "InfrastructureFingerprintEngine",
    "InfrastructureFingerprint",
    "FingerprintComponent",
    "AttackLifecycleEngine",
    "AttackLifecycle",
    "LifecycleStage",
    "ThreatClusteringEngine",
    "ThreatCluster",
    "ClusterMember",
    "AttackAttributionEngine",
    "AttributionResult",
    "AttributionHypothesis",
    "TTPMappingEngine",
    "TTPReference",
    "KillChainPhase",
    "MITRETechnique",
    "AnalystWorkbenchEngine",
    "InvestigationReport",
    "IntelligenceSummary",
    "GlobalCorrelationEngine",
    "CorrelationResult",
    "CorrelationMatch",
    "IntelligenceRecommendationEngine",
    "IntelligenceRecommendation",
    "RecommendationPriority",
    "InvestigationAPIService",
    "InvestigationQuery",
    "InvestigationResult",
    "ThreatVisualizationEngine",
    "ThreatGraphViz",
    "ThreatActorNetworkViz",
    "ClusterExplorerViz",
    "ThreatPerformanceEngine",
    "ThreatCacheManager",
    "IncrementalIndex",
    "ThreatSecurityEngine",
    "IntegrityCheck",
    "AuditEntry",
    "ThreatReportingEngine",
    "ThreatIntelligenceReport",
    "ExecutiveReport",
    "SOCInvestigationReport",
    "GlobalThreatIntelligenceService",
]
