"""
PhishGuard AI – AI Security Analyst Agent
===========================================
Phase 13: Tier-2/Tier-3 SOC analyst behavior — orchestrates existing engines
to perform complete incident analysis, generate hypotheses, build attack chains,
estimate impact, and produce analyst-quality reports.

Architecture:
  AIAnalystAgent (orchestrator)
    ├── InvestigationEngine (reused)
    ├── AIReasoningEngine (reused)
    ├── HypothesisEngine (new)
    ├── AttackChainBuilder (new)
    ├── BusinessImpactAnalyzer (new)
    ├── BlastRadiusEstimator (new)
    ├── ConfidenceEstimator (new)
    ├── AttackNarrativeGenerator (new)
    ├── ReportGenerator (new)
    └── AnalystMemory (new)
"""

from src.services.enterprise_soc.agent.ai_analyst.analyst_agent import (
    AIAnalystAgent,
)
from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AnalystReport,
    AttackChain,
    AttackChainStage,
    BlastRadius,
    BusinessImpact,
    ConfidenceReport,
    ConfidenceFactor,
    Hypothesis,
    HypothesisStatus,
    AttackNarrative,
    NarrativeEvent,
    AnalystFeedback,
    ReportFormat,
    AttackChainModel,
    ImpactSeverity,
    RecoveryComplexity,
)
from src.services.enterprise_soc.agent.ai_analyst.analyst_memory import (
    AnalystMemory,
)
from src.services.enterprise_soc.agent.ai_analyst.attack_chain_builder import (
    AttackChainBuilder,
)
from src.services.enterprise_soc.agent.ai_analyst.hypothesis_engine import (
    HypothesisEngine,
)
from src.services.enterprise_soc.agent.ai_analyst.business_impact_analyzer import (
    BusinessImpactAnalyzer,
)
from src.services.enterprise_soc.agent.ai_analyst.blast_radius_estimator import (
    BlastRadiusEstimator,
)
from src.services.enterprise_soc.agent.ai_analyst.confidence_estimator import (
    ConfidenceEstimator,
)
from src.services.enterprise_soc.agent.ai_analyst.attack_narrative import (
    AttackNarrativeGenerator,
)
from src.services.enterprise_soc.agent.ai_analyst.report_generator import (
    ReportGenerator,
)

__all__ = [
    "AIAnalystAgent",
    "AnalystReport", "AttackChain", "AttackChainStage",
    "BlastRadius", "BusinessImpact",
    "ConfidenceReport", "ConfidenceFactor",
    "Hypothesis", "HypothesisStatus",
    "AttackNarrative", "NarrativeEvent",
    "AnalystFeedback", "ReportFormat",
    "AttackChainModel", "ImpactSeverity", "RecoveryComplexity",
    "AnalystMemory",
    "AttackChainBuilder", "HypothesisEngine",
    "BusinessImpactAnalyzer", "BlastRadiusEstimator",
    "ConfidenceEstimator", "AttackNarrativeGenerator",
    "ReportGenerator",
]
