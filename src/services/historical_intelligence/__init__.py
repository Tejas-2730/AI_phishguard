"""
PhishGuard AI – Historical Intelligence
=========================================
Phase 8: Historical Intelligence & Knowledge Graph.

Adds TIME to the platform. Every scan becomes immutable. 
The platform remembers previous scans, understands how a website evolves,
identifies long-term behavior, detects infrastructure changes,
and explains why trust changed over time.

All components are additive — they consume output from the
Evidence Engine, Trust Engine, and Intelligence Fusion Engine
without modifying them.
"""

from src.services.historical_intelligence.historical_db import (
    HistoricalScanStore,
    ScanRecord,
    ScanDiff,
)
from src.services.historical_intelligence.knowledge_graph import (
    KnowledgeGraphEngine,
    KnowledgeEntity,
    KnowledgeRelation,
    EntityType,
    RelationType,
)
from src.services.historical_intelligence.temporal_graph import (
    TemporalGraphEngine,
    TemporalEntity,
    TemporalRelation,
    TimeAwareEntity,
)
from src.services.historical_intelligence.change_detection import (
    ChangeDetectionEngine,
    ChangeEvent,
    ChangeType,
    ChangeSeverity,
)
from src.services.historical_intelligence.reputation_evolution import (
    ReputationEvolutionEngine,
    TrustTrend,
    ConfidenceTrend,
    RiskTrend,
    ReputationSnapshot,
)
from src.services.historical_intelligence.infrastructure_correlation import (
    InfrastructureCorrelationEngine,
    InfrastructureCluster,
    InfrastructureSignal,
)
from src.services.historical_intelligence.campaign_detection import (
    CampaignDetectionEngine,
    CampaignCluster,
    CampaignEvidence,
)
from src.services.historical_intelligence.temporal_reasoning import (
    TemporalReasoningEngine,
    TemporalExplanation,
)
from src.services.historical_intelligence.historical_explainability import (
    HistoricalExplainabilityEngine,
    TrustChangeExplanation,
    EvidenceChange,
    BeforeAfterComparison,
)
from src.services.historical_intelligence.timeline_api import (
    TimelineService,
    TimelineEntry,
    TrustHistoryPoint,
    EvidenceHistoryPoint,
)
from src.services.historical_intelligence.visualization_support import (
    VisualizationSupportEngine,
    KnowledgeGraphViz,
    TimelineViz,
    CampaignGraphViz,
    InfrastructureGraphViz,
    TrustChartViz,
)
from src.services.historical_intelligence.historical_search import (
    HistoricalSearchEngine,
    SearchQuery,
    SearchResult,
    SearchFilter,
)
from src.services.historical_intelligence.predictive_analytics import (
    PredictiveAnalyticsEngine,
    Forecast,
    TrendForecast,
    ProbabilityEstimate,
)
from src.services.historical_intelligence.performance import (
    HistoricalPerformanceEngine,
    CacheManager,
    IndexManager,
)
from src.services.historical_intelligence.reporting import (
    HistoricalReportingEngine,
    HistoricalReport,
    TimelineReport,
    InfrastructureReport,
    CampaignReport,
    TrustEvolutionReport,
    KnowledgeGraphSummary,
    ChangeSummary,
    RiskEvolutionReport,
)
from src.services.historical_intelligence.orchestrator import (
    HistoricalIntelligenceService,
)

__all__ = [
    "HistoricalScanStore",
    "ScanRecord",
    "ScanDiff",
    "KnowledgeGraphEngine",
    "KnowledgeEntity",
    "KnowledgeRelation",
    "EntityType",
    "RelationType",
    "TemporalGraphEngine",
    "TemporalEntity",
    "TemporalRelation",
    "TimeAwareEntity",
    "ChangeDetectionEngine",
    "ChangeEvent",
    "ChangeType",
    "ChangeSeverity",
    "ReputationEvolutionEngine",
    "TrustTrend",
    "ConfidenceTrend",
    "RiskTrend",
    "ReputationSnapshot",
    "InfrastructureCorrelationEngine",
    "InfrastructureCluster",
    "InfrastructureSignal",
    "CampaignDetectionEngine",
    "CampaignCluster",
    "CampaignEvidence",
    "TemporalReasoningEngine",
    "TemporalExplanation",
    "HistoricalExplainabilityEngine",
    "TrustChangeExplanation",
    "EvidenceChange",
    "BeforeAfterComparison",
    "TimelineService",
    "TimelineEntry",
    "TrustHistoryPoint",
    "EvidenceHistoryPoint",
    "VisualizationSupportEngine",
    "KnowledgeGraphViz",
    "TimelineViz",
    "CampaignGraphViz",
    "InfrastructureGraphViz",
    "TrustChartViz",
    "HistoricalSearchEngine",
    "SearchQuery",
    "SearchResult",
    "SearchFilter",
    "PredictiveAnalyticsEngine",
    "Forecast",
    "TrendForecast",
    "ProbabilityEstimate",
    "HistoricalPerformanceEngine",
    "CacheManager",
    "HistoricalReportingEngine",
    "HistoricalReport",
    "TimelineReport",
    "InfrastructureReport",
    "CampaignReport",
    "TrustEvolutionReport",
    "KnowledgeGraphSummary",
    "ChangeSummary",
    "RiskEvolutionReport",
    "HistoricalIntelligenceService",
]
