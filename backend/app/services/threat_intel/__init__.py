"""PhishGuard threat-intelligence provider framework (Phase 2)."""

from app.services.threat_intel.base import IntelProvider, ProviderResult
from app.services.threat_intel.registry import (
    IntelOrchestrator, ThreatIntelRegistry,
    get_orchestrator, get_registry,
)

__all__ = [
    "IntelProvider",
    "ProviderResult",
    "IntelOrchestrator",
    "ThreatIntelRegistry",
    "get_orchestrator",
    "get_registry",
]
