"""
PhishGuard AI – Intelligence Fusion Engine (IFE)
==================================================
Sits above all existing intelligence collectors and services.

Transforms evidence from an unstructured collection
into a structured, reasoned, explainable trust decision.

Modules:
  - EvidenceGraph:        Nodes, edges, relationships
  - EvidenceLinker:       Automatic evidence linking
  - ContradictionDetector: Cross-evidence contradiction detection
  - ConfidencePropagator: Dynamic confidence recalculation
  - EvidenceWeighting:    Context-aware dynamic weighting
  - RiskReasoner:         Risk chain analysis
  - TrustReasoner:        Signal classification
  - DecisionExplainer:    Human-readable reasoning
  - QualityEngineV2:      Enhanced quality detection
  - FusionAPI:            Graph API for frontend
  - ReasoningReport:      Comprehensive report generation
  - FusionEngine:         Main orchestrator
"""

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceNode,
    EvidenceEdge,
    RelationshipType,
    EvidenceGraph,
)
from src.services.intelligence_fusion.evidence_linker import EvidenceLinker
from src.services.intelligence_fusion.contradiction_detector import (
    ContradictionDetector,
    Contradiction,
    ContradictionType,
)
from src.services.intelligence_fusion.confidence_propagator import ConfidencePropagator
from src.services.intelligence_fusion.evidence_weighting import EvidenceWeighting
from src.services.intelligence_fusion.risk_reasoner import RiskReasoner, Risk, RiskChain
from src.services.intelligence_fusion.trust_reasoner import TrustReasoner, SignalStrength
from src.services.intelligence_fusion.decision_explainer import DecisionExplainer
from src.services.intelligence_fusion.quality_engine_v2 import QualityEngineV2
from src.services.intelligence_fusion.fusion_api import FusionAPI
from src.services.intelligence_fusion.reasoning_report import ReasoningReport
from src.services.intelligence_fusion.fusion_engine import FusionEngine

__all__ = [
    "EvidenceNode",
    "EvidenceEdge",
    "RelationshipType",
    "EvidenceGraph",
    "EvidenceLinker",
    "ContradictionDetector",
    "Contradiction",
    "ContradictionType",
    "ConfidencePropagator",
    "EvidenceWeighting",
    "RiskReasoner",
    "Risk",
    "RiskChain",
    "TrustReasoner",
    "SignalStrength",
    "DecisionExplainer",
    "QualityEngineV2",
    "FusionAPI",
    "ReasoningReport",
    "FusionEngine",
]
