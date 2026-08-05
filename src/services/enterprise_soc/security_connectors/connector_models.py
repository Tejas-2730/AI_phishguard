"""
PhishGuard AI – Security Connector Models
===========================================
Phase 12.5: Data models for the Security Tool Connector Framework.

Defines connector configuration, execution results, capability types,
and action mappings for all supported security tools.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ConnectorType(str, Enum):
    """Categories of security tool connectors."""
    FIREWALL = "firewall"
    ENDPOINT = "endpoint"
    EMAIL = "email"
    THREAT_INTEL = "threat_intel"
    IDENTITY = "identity"
    NETWORK = "network"
    SIEM = "siem"
    OTHER = "other"


class ConnectorStatus(str, Enum):
    """Operational status of a connector."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    ERROR = "error"
    CONFIGURING = "configuring"
    RATE_LIMITED = "rate_limited"
    UNAUTHORIZED = "unauthorized"


class ConnectorAction(str, Enum):
    """Standardized actions that security connectors can perform."""
    # Firewall actions
    BLOCK_DOMAIN = "block_domain"
    UNBLOCK_DOMAIN = "unblock_domain"
    BLOCK_IP = "block_ip"
    UNBLOCK_IP = "unblock_ip"
    BLOCK_URL = "block_url"
    UNBLOCK_URL = "unblock_url"
    GET_DOMAIN_STATUS = "get_domain_status"  # Phase 12.7
    GET_ZONE_INFO = "get_zone_info"  # Phase 12.7

    # Endpoint actions
    ISOLATE_HOST = "isolate_host"
    RELEASE_HOST = "release_host"
    SCAN_ENDPOINT = "scan_endpoint"
    COLLECT_ARTIFACTS = "collect_artifacts"
    KILL_PROCESS = "kill_process"
    GET_HOST_STATUS = "get_host_status"  # Phase 12.7
    GET_ALERTS = "get_alerts"  # Phase 12.7
    GET_DEVICE_INFO = "get_device_info"  # Phase 12.7

    # Email actions
    QUARANTINE_EMAIL = "quarantine_email"
    RELEASE_EMAIL = "release_email"
    SEARCH_MAILBOX = "search_mailbox"
    DELETE_MESSAGE = "delete_message"
    RESET_USER_PASSWORD = "reset_user_password"

    # Threat Intel actions
    CHECK_REPUTATION = "check_reputation"
    SUBMIT_URL = "submit_url"
    SUBMIT_FILE = "submit_file"
    GET_IOC_DETAILS = "get_ioc_details"
    CHECK_IP = "check_ip"
    CHECK_DOMAIN = "check_domain"
    CHECK_HASH = "check_hash"
    URL_SCAN = "url_scan"  # Phase 12.7
    IP_REPUTATION = "ip_reputation"  # Phase 12.7
    HASH_LOOKUP = "hash_lookup"  # Phase 12.7


# Action → Required connector type mapping
ACTION_CONNECTOR_TYPE_MAP: Dict[ConnectorAction, ConnectorType] = {
    ConnectorAction.BLOCK_DOMAIN: ConnectorType.FIREWALL,
    ConnectorAction.UNBLOCK_DOMAIN: ConnectorType.FIREWALL,
    ConnectorAction.BLOCK_IP: ConnectorType.FIREWALL,
    ConnectorAction.UNBLOCK_IP: ConnectorType.FIREWALL,
    ConnectorAction.BLOCK_URL: ConnectorType.FIREWALL,
    ConnectorAction.UNBLOCK_URL: ConnectorType.FIREWALL,
    ConnectorAction.GET_DOMAIN_STATUS: ConnectorType.FIREWALL,
    ConnectorAction.GET_ZONE_INFO: ConnectorType.FIREWALL,
    ConnectorAction.ISOLATE_HOST: ConnectorType.ENDPOINT,
    ConnectorAction.RELEASE_HOST: ConnectorType.ENDPOINT,
    ConnectorAction.SCAN_ENDPOINT: ConnectorType.ENDPOINT,
    ConnectorAction.COLLECT_ARTIFACTS: ConnectorType.ENDPOINT,
    ConnectorAction.KILL_PROCESS: ConnectorType.ENDPOINT,
    ConnectorAction.GET_HOST_STATUS: ConnectorType.ENDPOINT,
    ConnectorAction.GET_ALERTS: ConnectorType.ENDPOINT,
    ConnectorAction.GET_DEVICE_INFO: ConnectorType.ENDPOINT,
    ConnectorAction.QUARANTINE_EMAIL: ConnectorType.EMAIL,
    ConnectorAction.RELEASE_EMAIL: ConnectorType.EMAIL,
    ConnectorAction.SEARCH_MAILBOX: ConnectorType.EMAIL,
    ConnectorAction.DELETE_MESSAGE: ConnectorType.EMAIL,
    ConnectorAction.RESET_USER_PASSWORD: ConnectorType.EMAIL,
    ConnectorAction.CHECK_REPUTATION: ConnectorType.THREAT_INTEL,
    ConnectorAction.SUBMIT_URL: ConnectorType.THREAT_INTEL,
    ConnectorAction.SUBMIT_FILE: ConnectorType.THREAT_INTEL,
    ConnectorAction.GET_IOC_DETAILS: ConnectorType.THREAT_INTEL,
    ConnectorAction.CHECK_IP: ConnectorType.THREAT_INTEL,
    ConnectorAction.CHECK_DOMAIN: ConnectorType.THREAT_INTEL,
    ConnectorAction.CHECK_HASH: ConnectorType.THREAT_INTEL,
    ConnectorAction.URL_SCAN: ConnectorType.THREAT_INTEL,
    ConnectorAction.IP_REPUTATION: ConnectorType.THREAT_INTEL,
    ConnectorAction.HASH_LOOKUP: ConnectorType.THREAT_INTEL,
}


class ActionRiskLevel(str, Enum):
    """Risk level associated with executing an action."""
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Risk levels for each action type
ACTION_RISK_MAP: Dict[ConnectorAction, ActionRiskLevel] = {
    # Firewall — high/critical impact
    ConnectorAction.BLOCK_DOMAIN: ActionRiskLevel.HIGH,
    ConnectorAction.UNBLOCK_DOMAIN: ActionRiskLevel.HIGH,
    ConnectorAction.BLOCK_IP: ActionRiskLevel.HIGH,
    ConnectorAction.UNBLOCK_IP: ActionRiskLevel.HIGH,
    ConnectorAction.BLOCK_URL: ActionRiskLevel.HIGH,
    ConnectorAction.UNBLOCK_URL: ActionRiskLevel.HIGH,
    # Endpoint — critical impact
    ConnectorAction.ISOLATE_HOST: ActionRiskLevel.CRITICAL,
    ConnectorAction.RELEASE_HOST: ActionRiskLevel.CRITICAL,
    ConnectorAction.SCAN_ENDPOINT: ActionRiskLevel.MEDIUM,
    ConnectorAction.COLLECT_ARTIFACTS: ActionRiskLevel.MEDIUM,
    ConnectorAction.KILL_PROCESS: ActionRiskLevel.CRITICAL,
    # Email — medium/high
    ConnectorAction.QUARANTINE_EMAIL: ActionRiskLevel.HIGH,
    ConnectorAction.RELEASE_EMAIL: ActionRiskLevel.HIGH,
    ConnectorAction.SEARCH_MAILBOX: ActionRiskLevel.MEDIUM,
    ConnectorAction.DELETE_MESSAGE: ActionRiskLevel.HIGH,
    ConnectorAction.RESET_USER_PASSWORD: ActionRiskLevel.CRITICAL,
    # Threat intel — low/informational
    ConnectorAction.CHECK_REPUTATION: ActionRiskLevel.INFORMATIONAL,
    ConnectorAction.SUBMIT_URL: ActionRiskLevel.LOW,
    ConnectorAction.SUBMIT_FILE: ActionRiskLevel.LOW,
    ConnectorAction.GET_IOC_DETAILS: ActionRiskLevel.INFORMATIONAL,
    ConnectorAction.CHECK_IP: ActionRiskLevel.INFORMATIONAL,
    ConnectorAction.CHECK_DOMAIN: ActionRiskLevel.INFORMATIONAL,
    ConnectorAction.CHECK_HASH: ActionRiskLevel.INFORMATIONAL,
}


# Action → Required Roles (Phase 12.6 Complete RBAC)
# Defines which SOC roles are permitted to execute each action
ACTION_ROLE_MAP: Dict[ConnectorAction, List[str]] = {
    # Firewall — requires senior approval
    ConnectorAction.BLOCK_DOMAIN: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.UNBLOCK_DOMAIN: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.BLOCK_IP: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.UNBLOCK_IP: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.BLOCK_URL: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.UNBLOCK_URL: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    # Endpoint — critical actions require SOC_MANAGER+
    ConnectorAction.ISOLATE_HOST: ["SOC_MANAGER", "ADMIN"],
    ConnectorAction.RELEASE_HOST: ["SOC_MANAGER", "ADMIN"],
    ConnectorAction.SCAN_ENDPOINT: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.COLLECT_ARTIFACTS: ["SOC_MANAGER", "ADMIN"],
    ConnectorAction.KILL_PROCESS: ["SOC_MANAGER", "ADMIN"],
    # Email — high risk
    ConnectorAction.QUARANTINE_EMAIL: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.RELEASE_EMAIL: ["SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.SEARCH_MAILBOX: ["ANALYST", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.DELETE_MESSAGE: ["SOC_MANAGER", "ADMIN"],
    ConnectorAction.RESET_USER_PASSWORD: ["SOC_MANAGER", "ADMIN"],
    # Threat intel — most analysts can read
    ConnectorAction.CHECK_REPUTATION: ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.SUBMIT_URL: ["THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.SUBMIT_FILE: ["THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.GET_IOC_DETAILS: ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.CHECK_IP: ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.CHECK_DOMAIN: ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
    ConnectorAction.CHECK_HASH: ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"],
}


# Required RBAC permissions for each action
ACTION_REQUIRED_PERMISSIONS_MAP: Dict[ConnectorAction, str] = {
    ConnectorAction.BLOCK_DOMAIN: "connector:block",
    ConnectorAction.UNBLOCK_DOMAIN: "connector:unblock",
    ConnectorAction.BLOCK_IP: "connector:block",
    ConnectorAction.UNBLOCK_IP: "connector:unblock",
    ConnectorAction.BLOCK_URL: "connector:block",
    ConnectorAction.UNBLOCK_URL: "connector:unblock",
    ConnectorAction.ISOLATE_HOST: "connector:isolate",
    ConnectorAction.RELEASE_HOST: "connector:release",
    ConnectorAction.SCAN_ENDPOINT: "connector:scan",
    ConnectorAction.COLLECT_ARTIFACTS: "connector:collect",
    ConnectorAction.KILL_PROCESS: "connector:kill_process",
    ConnectorAction.QUARANTINE_EMAIL: "connector:quarantine",
    ConnectorAction.RELEASE_EMAIL: "connector:release",
    ConnectorAction.SEARCH_MAILBOX: "connector:search",
    ConnectorAction.DELETE_MESSAGE: "connector:delete",
    ConnectorAction.RESET_USER_PASSWORD: "connector:reset_password",
    ConnectorAction.CHECK_REPUTATION: "connector:check_reputation",
    ConnectorAction.SUBMIT_URL: "connector:submit",
    ConnectorAction.SUBMIT_FILE: "connector:submit",
    ConnectorAction.GET_IOC_DETAILS: "connector:read",
    ConnectorAction.CHECK_IP: "connector:check_reputation",
    ConnectorAction.CHECK_DOMAIN: "connector:check_reputation",
    ConnectorAction.CHECK_HASH: "connector:check_reputation",
}


# Rollback mapping: forward action → reverse action
CONNECTOR_ROLLBACK_MAP: Dict[ConnectorAction, Optional[ConnectorAction]] = {
    ConnectorAction.BLOCK_DOMAIN: ConnectorAction.UNBLOCK_DOMAIN,
    ConnectorAction.UNBLOCK_DOMAIN: ConnectorAction.BLOCK_DOMAIN,
    ConnectorAction.BLOCK_IP: ConnectorAction.UNBLOCK_IP,
    ConnectorAction.UNBLOCK_IP: ConnectorAction.BLOCK_IP,
    ConnectorAction.BLOCK_URL: ConnectorAction.UNBLOCK_URL,
    ConnectorAction.UNBLOCK_URL: ConnectorAction.BLOCK_URL,
    ConnectorAction.ISOLATE_HOST: ConnectorAction.RELEASE_HOST,
    ConnectorAction.RELEASE_HOST: ConnectorAction.ISOLATE_HOST,
    ConnectorAction.QUARANTINE_EMAIL: ConnectorAction.RELEASE_EMAIL,
    ConnectorAction.RELEASE_EMAIL: ConnectorAction.QUARANTINE_EMAIL,
    ConnectorAction.SCAN_ENDPOINT: None,
    ConnectorAction.COLLECT_ARTIFACTS: None,
    ConnectorAction.KILL_PROCESS: None,
    ConnectorAction.SEARCH_MAILBOX: None,
    ConnectorAction.DELETE_MESSAGE: None,
    ConnectorAction.RESET_USER_PASSWORD: None,
    ConnectorAction.CHECK_REPUTATION: None,
    ConnectorAction.SUBMIT_URL: None,
    ConnectorAction.SUBMIT_FILE: None,
    ConnectorAction.GET_IOC_DETAILS: None,
    ConnectorAction.CHECK_IP: None,
    ConnectorAction.CHECK_DOMAIN: None,
    ConnectorAction.CHECK_HASH: None,
}


# ════════════════════════════════════════════════════════════════════════════
# Phase 12.7 — New action map entries (added after dict definitions)
# ════════════════════════════════════════════════════════════════════════════

# Risk levels — read-only actions are low/informational
ACTION_RISK_MAP[ConnectorAction.GET_DOMAIN_STATUS] = ActionRiskLevel.INFORMATIONAL
ACTION_RISK_MAP[ConnectorAction.GET_ZONE_INFO] = ActionRiskLevel.INFORMATIONAL
ACTION_RISK_MAP[ConnectorAction.GET_HOST_STATUS] = ActionRiskLevel.LOW
ACTION_RISK_MAP[ConnectorAction.GET_ALERTS] = ActionRiskLevel.LOW
ACTION_RISK_MAP[ConnectorAction.GET_DEVICE_INFO] = ActionRiskLevel.LOW
ACTION_RISK_MAP[ConnectorAction.URL_SCAN] = ActionRiskLevel.LOW
ACTION_RISK_MAP[ConnectorAction.IP_REPUTATION] = ActionRiskLevel.INFORMATIONAL
ACTION_RISK_MAP[ConnectorAction.HASH_LOOKUP] = ActionRiskLevel.INFORMATIONAL

# Role mappings — read-only actions available to all analysts
ACTION_ROLE_MAP[ConnectorAction.GET_DOMAIN_STATUS] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]
ACTION_ROLE_MAP[ConnectorAction.GET_ZONE_INFO] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]
ACTION_ROLE_MAP[ConnectorAction.GET_HOST_STATUS] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]
ACTION_ROLE_MAP[ConnectorAction.GET_ALERTS] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]
ACTION_ROLE_MAP[ConnectorAction.GET_DEVICE_INFO] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]
ACTION_ROLE_MAP[ConnectorAction.URL_SCAN] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]
ACTION_ROLE_MAP[ConnectorAction.IP_REPUTATION] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]
ACTION_ROLE_MAP[ConnectorAction.HASH_LOOKUP] = ["ANALYST", "THREAT_HUNTER", "SENIOR_ANALYST", "SOC_MANAGER", "ADMIN"]

# Permission mappings
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.GET_DOMAIN_STATUS] = "connector:read"
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.GET_ZONE_INFO] = "connector:read"
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.GET_HOST_STATUS] = "connector:read"
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.GET_ALERTS] = "connector:read"
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.GET_DEVICE_INFO] = "connector:read"
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.URL_SCAN] = "connector:submit"
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.IP_REPUTATION] = "connector:check_reputation"
ACTION_REQUIRED_PERMISSIONS_MAP[ConnectorAction.HASH_LOOKUP] = "connector:check_reputation"

# Rollback — read-only actions have no rollback
CONNECTOR_ROLLBACK_MAP[ConnectorAction.GET_DOMAIN_STATUS] = None
CONNECTOR_ROLLBACK_MAP[ConnectorAction.GET_ZONE_INFO] = None
CONNECTOR_ROLLBACK_MAP[ConnectorAction.GET_HOST_STATUS] = None
CONNECTOR_ROLLBACK_MAP[ConnectorAction.GET_ALERTS] = None
CONNECTOR_ROLLBACK_MAP[ConnectorAction.GET_DEVICE_INFO] = None
CONNECTOR_ROLLBACK_MAP[ConnectorAction.URL_SCAN] = None
CONNECTOR_ROLLBACK_MAP[ConnectorAction.IP_REPUTATION] = None
CONNECTOR_ROLLBACK_MAP[ConnectorAction.HASH_LOOKUP] = None


# ── Configuration Models ──────────────────────────────────────────


@dataclass
class ConnectorConfig:
    """Configuration for a security tool connector."""
    connector_name: str = ""
    connector_type: ConnectorType = ConnectorType.OTHER
    provider: str = ""
    version: str = "1.0.0"
    description: str = ""
    enabled: bool = True
    timeout_seconds: int = 30
    max_retries: int = 3
    retry_delay_seconds: float = 1.0
    rate_limit_per_minute: int = 60
    supported_actions: List[ConnectorAction] = field(default_factory=list)
    config_data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "connector_name": self.connector_name,
            "connector_type": self.connector_type.value,
            "provider": self.provider,
            "version": self.version,
            "description": self.description,
            "enabled": self.enabled,
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "supported_actions": [a.value for a in self.supported_actions],
        }


# ── Execution Models ──────────────────────────────────────────────


# ── Backoff Sequence (Phase 12.6) ──────────────────────────────────────────

BACKOFF_SEQUENCE: list[float] = [1.0, 5.0, 30.0]
"""
Phase 12.6 Retry backoff sequence.

Attempt 1: 1 second
Attempt 2: 5 seconds
Attempt 3: 30 seconds

Matches enterprise SOAR best practices.
"""


# ── Connector Execution Response (Phase 12.6) ─────────────────────────────

@dataclass
class ConnectorExecutionResponse:
    """
    Standardized response format for all connector execution paths.

    Replaces ad-hoc dict responses with a consistent schema that
    the PlaybookExecutor and API routes can reliably parse.
    """
    success: bool = False
    action: str = ""
    target: str = ""
    error_type: str = ""  # "RBAC_DENIED", "TIMEOUT", "AUTH_FAILED", "CONNECTOR_ERROR", etc.
    message: str = ""
    connector_name: str = ""
    duration_ms: float = 0.0
    retry_count: int = 0
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "action": self.action,
            "target": self.target,
            "error_type": self.error_type,
            "message": self.message,
            "connector_name": self.connector_name,
            "duration_ms": round(self.duration_ms, 1),
            "retry_count": self.retry_count,
            "data": self.data,
        }


@dataclass
class ConnectorResult:
    """Result of executing an action through a security connector."""
    success: bool = False
    action: str = ""
    target: str = ""
    status_code: int = 0
    message: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    duration_ms: float = 0.0
    retry_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "action": self.action,
            "target": self.target,
            "status_code": self.status_code,
            "message": self.message,
            "data": self.data,
            "error": self.error,
            "duration_ms": round(self.duration_ms, 1),
            "retry_count": self.retry_count,
        }


@dataclass
class ConnectorExecution:
    """Record of a connector execution with full audit trail."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    connector_name: str = ""
    connector_type: ConnectorType = ConnectorType.OTHER
    action: str = ""
    target: str = ""
    status: str = "pending"  # pending, executing, completed, failed, rolled_back
    request: Dict[str, Any] = field(default_factory=dict)
    response: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    duration_ms: float = 0.0
    retry_count: int = 0
    approved_by: str = ""
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "connector_name": self.connector_name,
            "connector_type": self.connector_type.value,
            "action": self.action,
            "target": self.target,
            "status": self.status,
            "request": self.request,
            "response": self.response,
            "error": self.error,
            "duration_ms": round(self.duration_ms, 1),
            "retry_count": self.retry_count,
            "approved_by": self.approved_by,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


@dataclass
class HealthCheckResult:
    """Result of a connector health check."""
    healthy: bool = False
    connector_name: str = ""
    latency_ms: float = 0.0
    message: str = ""
    error: Optional[str] = None
    status: ConnectorStatus = ConnectorStatus.INACTIVE

    def to_dict(self) -> Dict[str, Any]:
        return {
            "healthy": self.healthy,
            "connector_name": self.connector_name,
            "latency_ms": round(self.latency_ms, 1),
            "message": self.message,
            "error": self.error,
            "status": self.status.value,
        }
