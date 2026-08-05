"""
PhishGuard AI – Enterprise SOC, Threat Hunting & IOC Intelligence Platform
===========================================================================
Phase 10: Transforms PhishGuard from a Threat Intelligence Platform
into a complete operational Security Operations Center (SOC) platform.

Builds on Phases 1-9. Every component is additive and backward compatible.

Capabilities:
  - IOC Intelligence Platform with persistent repository
  - IOC Correlation Engine (auto-matches against historical + global data)
  - Threat Hunting Engine (boolean logic, wildcards, time filters)
  - Investigation Case Management
  - Analyst Collaboration (comments, bookmarks, annotations)
  - Alert Engine with automated generation
  - Alert Correlation (dedup, clustering, noise suppression)
  - Incident Response workflows
  - Automated Playbook Engine
  - SOC Dashboard with real-time metrics
  - Graph Explorer for interactive threat investigation
  - Intelligence Timeline
  - Enterprise Reporting (PDF, JSON, CSV)
  - AI Security Assistant for analysts
"""

from src.services.enterprise_soc.ioc_repository import (
    IOCRepository,
    IOCEntry,
    IOCObservation,
    IOCType,
    IOCSeverity,
)
from src.services.enterprise_soc.ioc_correlation import (
    IOCCorrelationEngine,
    IOCCorrelationResult,
    IOCCorrelationMatch,
)
from src.services.enterprise_soc.threat_hunting import (
    ThreatHuntingEngine,
    HuntingQuery,
    HuntingResult,
    SavedHunt,
)
from src.services.enterprise_soc.case_management import (
    CaseManagementEngine,
    InvestigationCase,
    CaseStatus,
    CasePriority,
    CaseTask,
    CaseNote,
    CaseEvidence,
)
from src.services.enterprise_soc.analyst_collaboration import (
    AnalystCollaborationEngine,
    AnalystComment,
    Bookmark,
    Annotation,
    SavedSearch,
    InvestigationSession,
)
from src.services.enterprise_soc.alert_engine import (
    AlertEngine,
    Alert,
    AlertPriority,
    AlertSeverity,
    AlertSource,
)
from src.services.enterprise_soc.alert_correlation import (
    AlertCorrelationEngine,
    AlertGroup,
    AlertChain,
    CorrelationRule,
)
from src.services.enterprise_soc.incident_response import (
    IncidentResponseEngine,
    ResponseAction,
    ResponseWorkflow,
    ActionType,
)
from src.services.enterprise_soc.playbook_engine import (
    PlaybookEngine,
    Playbook,
    PlaybookStep,
    PlaybookExecution,
    PlaybookTrigger,
)
from src.services.enterprise_soc.soc_dashboard import (
    SOCDashboardEngine,
    DashboardMetrics,
    ThreatTrend,
    MITRECoverage,
    CaseAgingReport,
    SOCPerformanceMetrics,
)
from src.services.enterprise_soc.graph_explorer import (
    GraphExplorerEngine,
    ExplorerQuery,
    ExplorerResult,
    GraphLayout,
)
from src.services.enterprise_soc.intelligence_timeline import (
    IntelligenceTimelineEngine,
    TimelineEvent,
    TimelineQuery,
    TimelineSpan,
)
from src.services.enterprise_soc.soc_reporting import (
    SOCReportingEngine,
    SOCDailyReport,
    IOCReport,
    IncidentReport,
    ThreatHuntingReport,
    CaseReport,
    ExecutiveSummary,
    TechnicalReport,
    CampaignIntelReport,
    ActorIntelReport,
    MITRECoverageReport,
    ExportFormat,
)
from src.services.enterprise_soc.soc_performance import (
    SOCPerformanceEngine,
    SOCPerformanceReport,
)
from src.services.enterprise_soc.soc_security import (
    SOCSecurityEngine,
    SOCIntegrityReport,
    EvidenceIntegrityCheck,
    AuditTrailEntry,
)
from src.services.enterprise_soc.ai_security_assistant import (
    AISecurityAssistant,
    AssistantResponse,
    InvestigationSummary,
    AttackPathAnalysis,
    AnomalyReport,
)
from src.services.enterprise_soc.orchestrator import (
    EnterpriseSOCService,
)
from src.services.enterprise_soc.agent import (
    AgentOrchestrator,
    AgentTriager,
    AgentMemory,
    AgentDecision,
    AgentState,
    AgentPriority,
    AgentAction,
    AgentStatus,
)
from src.services.enterprise_soc.agent.investigation import (
    InvestigationEngine,
    EvidenceCollector,
    AttackPathReconstructor,
    RootCauseAnalyzer,
    InvestigationMemory,
    InvestigationReport,
    EvidenceItem,
    AttackPathNode,
    RootCause,
    RootCauseType,
    EvidenceSource,
    InvestigationStatus,
    RiskLevel,
)
from src.services.enterprise_soc.agent.reasoning import (
    AIReasoningEngine,
    ThreatAnalyzer,
    AttackClassifier,
    ExplanationGenerator,
    RecommendationEngine,
    ReasoningMemory,
    SecurityReasoningReport,
    ThreatAnalysis,
    AttackClassification,
    Explanation,
    Recommendation,
    AttackCategory,
    AttackComplexity,
    RecommendationPriority,
    RecommendationCategory,
)
from src.services.enterprise_soc.agent.response import (
    AutonomousResponseEngine,
    ResponsePlanner,
    ActionValidator,
    ApprovalManager,
    PlaybookExecutor,
    RollbackManager,
    ResponseMemory,
    ResponseAction,
    ResponseActionType,
    ResponseActionCategory,
    ResponsePlan,
    ApprovalRecord,
    ExecutionReport,
    ActionStatus,
    RiskLevel,
)

__all__ = [
    # IOC Repository
    "IOCRepository", "IOCEntry", "IOCObservation", "IOCType", "IOCSeverity",
    # IOC Correlation
    "IOCCorrelationEngine", "IOCCorrelationResult", "IOCCorrelationMatch",
    # Threat Hunting
    "ThreatHuntingEngine", "HuntingQuery", "HuntingResult", "SavedHunt",
    # Case Management
    "CaseManagementEngine", "InvestigationCase", "CaseStatus", "CasePriority",
    "CaseTask", "CaseNote", "CaseEvidence",
    # Analyst Collaboration
    "AnalystCollaborationEngine", "AnalystComment", "Bookmark", "Annotation",
    "SavedSearch", "InvestigationSession",
    # Alert Engine
    "AlertEngine", "Alert", "AlertPriority", "AlertSeverity", "AlertSource",
    # Alert Correlation
    "AlertCorrelationEngine", "AlertGroup", "AlertChain", "CorrelationRule",
    # Incident Response
    "IncidentResponseEngine", "ResponseAction", "ResponseWorkflow", "ActionType",
    # Playbook Engine
    "PlaybookEngine", "Playbook", "PlaybookStep", "PlaybookExecution", "PlaybookTrigger",
    # SOC Dashboard
    "SOCDashboardEngine", "DashboardMetrics", "ThreatTrend",
    "MITRECoverage", "CaseAgingReport", "SOCPerformanceMetrics",
    # Graph Explorer
    "GraphExplorerEngine", "ExplorerQuery", "ExplorerResult", "GraphLayout",
    # Intelligence Timeline
    "IntelligenceTimelineEngine", "TimelineEvent", "TimelineQuery", "TimelineSpan",
    # SOC Reporting
    "SOCReportingEngine", "SOCDailyReport", "IOCReport", "IncidentReport",
    "ThreatHuntingReport", "CaseReport", "ExecutiveSummary", "TechnicalReport",
    "CampaignIntelReport", "ActorIntelReport", "MITRECoverageReport", "ExportFormat",
    # Performance
    "SOCPerformanceEngine", "SOCPerformanceReport",
    # Security
    "SOCSecurityEngine", "SOCIntegrityReport", "EvidenceIntegrityCheck", "AuditTrailEntry",
    # AI Assistant
    "AISecurityAssistant", "AssistantResponse", "InvestigationSummary",
    "AttackPathAnalysis", "AnomalyReport",
    # Orchestrator
    "EnterpriseSOCService",
    # Autonomous SOC Agent
    "AgentOrchestrator",
    "AgentTriager",
    "AgentMemory",
    "AgentDecision",
    "AgentState",
    "AgentPriority",
    "AgentAction",
    "AgentStatus",
    # Investigation Pipeline
    "InvestigationEngine",
    "EvidenceCollector",
    "AttackPathReconstructor",
    "RootCauseAnalyzer",
    "InvestigationMemory",
    "InvestigationReport",
    "EvidenceItem",
    "AttackPathNode",
    "RootCause",
    "RootCauseType",
    "EvidenceSource",
    "InvestigationStatus",
    "RiskLevel",
    # AI Reasoning Engine
    "AIReasoningEngine",
    "ThreatAnalyzer",
    "AttackClassifier",
    "ExplanationGenerator",
    "RecommendationEngine",
    "ReasoningMemory",
    "SecurityReasoningReport",
    "ThreatAnalysis",
    "AttackClassification",
    "Explanation",
    "Recommendation",
    "AttackCategory",
    "AttackComplexity",
    "RecommendationPriority",
    "RecommendationCategory",
    # Phase 12.4 SOAR
    "AutonomousResponseEngine",
    "ResponsePlanner",
    "ActionValidator",
    "ApprovalManager",
    "PlaybookExecutor",
    "RollbackManager",
    "ResponseMemory",
    "ResponseAction",
    "ResponseActionType",
    "ResponseActionCategory",
    "ResponsePlan",
    "ApprovalRecord",
    "ExecutionReport",
    "ActionStatus",
    "RiskLevel",
]
