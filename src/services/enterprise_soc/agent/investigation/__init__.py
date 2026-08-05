"""
PhishGuard AI – Autonomous SOC Investigation Pipeline
=======================================================
Phase 12.2: Transforms the SOC Agent from "detect and recommend" to
"detect → investigate → collect evidence → correlate → explain → create case".

Components:
  - InvestigationEngine: Pipeline orchestrator
  - EvidenceCollector: Queries all SOC engines for evidence
  - AttackPathReconstructor: Builds attack graphs
  - RootCauseAnalyzer: Determines root cause category
  - InvestigationMemory: Stores/retrieves investigation reports
"""

from src.services.enterprise_soc.agent.investigation.investigation_engine import (
    InvestigationEngine,
)
from src.services.enterprise_soc.agent.investigation.evidence_collector import (
    EvidenceCollector,
)
from src.services.enterprise_soc.agent.investigation.attack_path import (
    AttackPathReconstructor,
)
from src.services.enterprise_soc.agent.investigation.root_cause import (
    RootCauseAnalyzer,
)
from src.services.enterprise_soc.agent.investigation.investigation_memory import (
    InvestigationMemory,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    EvidenceItem,
    AttackPathNode,
    RootCause,
    RootCauseType,
    EvidenceSource,
    InvestigationStatus,
    RiskLevel,
)

__all__ = [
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
]
