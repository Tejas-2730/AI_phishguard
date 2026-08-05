"""
PhishGuard AI – AI Security Reasoning Engine
===============================================
Phase 12.3: Transforms the SOC Agent from "investigate and report" to
"reason, classify, explain, and recommend with AI-powered analysis."

Components:
  - AIReasoningEngine: Pipeline orchestrator
  - ThreatAnalyzer: Attack category, severity, goal, complexity, assets
  - AttackClassifier: MITRE ATT&CK technique mapping
  - ExplanationGenerator: Executive, technical, analyst explanations
  - RecommendationEngine: Prioritized immediate/investigation/long-term actions
  - ReasoningMemory: Stores/retrieves past reasoning and similar attacks
  - LLMProvider: Abstract interface for OpenAI, local, or fallback LLM
"""

from src.services.enterprise_soc.agent.reasoning.reasoning_engine import (
    AIReasoningEngine,
)
from src.services.enterprise_soc.agent.reasoning.threat_analyzer import (
    ThreatAnalyzer,
)
from src.services.enterprise_soc.agent.reasoning.attack_classifier import (
    AttackClassifier,
)
from src.services.enterprise_soc.agent.reasoning.explanation_generator import (
    ExplanationGenerator,
)
from src.services.enterprise_soc.agent.reasoning.recommendation_engine import (
    RecommendationEngine,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_memory import (
    ReasoningMemory,
)
from src.services.enterprise_soc.agent.reasoning.llm_provider import (
    LLMProvider,
    OpenAIProvider,
    FallbackProvider,
    create_llm_provider,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    SecurityReasoningReport,
    ThreatAnalysis,
    AttackClassification,
    AttackTechnique,
    Explanation,
    Recommendation,
    AttackCategory,
    AttackComplexity,
    RecommendationPriority,
    RecommendationCategory,
)

__all__ = [
    "AIReasoningEngine",
    "ThreatAnalyzer",
    "AttackClassifier",
    "ExplanationGenerator",
    "RecommendationEngine",
    "ReasoningMemory",
    "LLMProvider",
    "OpenAIProvider",
    "FallbackProvider",
    "create_llm_provider",
    "SecurityReasoningReport",
    "ThreatAnalysis",
    "AttackClassification",
    "AttackTechnique",
    "Explanation",
    "Recommendation",
    "AttackCategory",
    "AttackComplexity",
    "RecommendationPriority",
    "RecommendationCategory",
]
