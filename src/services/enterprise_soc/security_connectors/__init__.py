"""
PhishGuard AI – Security Tool Connector Framework
====================================================
Phase 12.5: Enterprise-grade integration layer for external security tools.

Transforms PhishGuard from a simulated SOAR system into a real
enterprise security orchestration platform by connecting to:

  - Firewall: Cloudflare, Palo Alto, FortiGate
  - Endpoint: CrowdStrike, SentinelOne, Microsoft Defender
  - Email: Microsoft 365, Google Workspace
  - Threat Intel: VirusTotal, AbuseIPDB, URLhaus

Architecture:
  BaseSecurityConnector (abstract)
        ↓
  ConnectorRegistry (dynamic registration)
        ↓
  ┌─────┬──────┬──────┬──────┐
  │ FW  │  EP  │Email │ TI   │
  └─────┴──────┴──────┴──────┘
        ↓
  ConnectorCredentialManager (encrypted secrets)
        ↓
  External Tool API
"""

from src.services.enterprise_soc.security_connectors.base_connector import (
    BaseSecurityConnector,
)
from src.services.enterprise_soc.security_connectors.connector_registry import (
    ConnectorRegistry,
    connector_registry,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorConfig,
    ConnectorExecution,
    ConnectorExecutionResponse,
    ConnectorResult,
    ConnectorStatus,
    ConnectorType,
    HealthCheckResult,
    ActionRiskLevel,
    ACTION_CONNECTOR_TYPE_MAP,
    ACTION_RISK_MAP,
    ACTION_REQUIRED_PERMISSIONS_MAP,
    CONNECTOR_ROLLBACK_MAP,
)
from src.services.enterprise_soc.security_connectors.credential_manager import (
    ConnectorCredentialManager,
    credential_manager,
)
from src.services.enterprise_soc.security_connectors.circuit_breaker import (
    CircuitBreaker,
)
from src.services.enterprise_soc.security_connectors.rate_limit_manager import (
    RateLimitManager,
    rate_limit_manager,
)

# Provider connectors (Phase 12.7 Enterprise Integration)
from src.services.enterprise_soc.security_connectors.providers.cloudflare import (
    CloudflareConnector,
)
from src.services.enterprise_soc.security_connectors.providers.crowdstrike import (
    CrowdStrikeConnector,
)
from src.services.enterprise_soc.security_connectors.providers.microsoft_defender import (
    MicrosoftDefenderConnector,
)
from src.services.enterprise_soc.security_connectors.providers.virustotal import (
    VirusTotalConnector,
)

__all__ = [
    # Base
    "BaseSecurityConnector",
    # Registry
    "ConnectorRegistry", "connector_registry",
    # Models
    "ConnectorAction", "ConnectorConfig", "ConnectorExecution",
    "ConnectorExecutionResponse",
    "ConnectorResult", "ConnectorStatus", "ConnectorType",
    "HealthCheckResult", "ActionRiskLevel",
    # Maps
    "ACTION_CONNECTOR_TYPE_MAP", "ACTION_RISK_MAP",
    "ACTION_REQUIRED_PERMISSIONS_MAP", "CONNECTOR_ROLLBACK_MAP",
    # Credentials
    "ConnectorCredentialManager", "credential_manager",
    # Circuit Breaker
    "CircuitBreaker",
    # Rate Limiting
    "RateLimitManager", "rate_limit_manager",
    # Provider Connectors (Phase 12.7)
    "CloudflareConnector",
    "CrowdStrikeConnector",
    "MicrosoftDefenderConnector",
    "VirusTotalConnector",
]
