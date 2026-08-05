"""
PhishGuard AI – Google Workspace Connector
=============================================
Phase 12.5: Google Workspace (Gmail) security connector.

Actions:
  - QUARANTINE_EMAIL: Apply a label to quarantine an email
  - SEARCH_MAILBOX:   Search messages in a Gmail mailbox
  - DELETE_MESSAGE:   Permanently delete an email message

Requires env vars:
  - PHISHGUARD_CONNECTOR_GOOGLE_WORKSPACE_SERVICE_ACCOUNT_KEY (JSON)
  - PHISHGUARD_CONNECTOR_GOOGLE_WORKSPACE_DELEGATED_ADMIN
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

import httpx

from src.services.enterprise_soc.security_connectors.base_connector import (
    BaseSecurityConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorConfig,
    ConnectorResult,
    ConnectorStatus,
    ConnectorType,
    HealthCheckResult,
)

logger = logging.getLogger(__name__)

GOOGLE_AUTH_URL = "https://oauth2.googleapis.com/token"
GOOGLE_GMAIL_API = "https://gmail.googleapis.com/gmail/v1"


class GoogleWorkspaceConnector(BaseSecurityConnector):
    """Google Workspace (Gmail) security connector."""

    connector_name = "google_workspace"
    connector_type = ConnectorType.EMAIL
    provider = "Google Workspace"
    supported_actions = [
        ConnectorAction.QUARANTINE_EMAIL,
        ConnectorAction.SEARCH_MAILBOX,
        ConnectorAction.DELETE_MESSAGE,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._service_account_key: Optional[Dict[str, Any]] = None
        self._delegated_admin: Optional[str] = None
        self._access_token: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        sa_key = self._credentials.get("service_account_key")
        self._delegated_admin = self._credentials.get("delegated_admin")

        if not sa_key:
            logger.error("GoogleWorkspace: service_account_key required")
            return False

        try:
            self._service_account_key = json.loads(sa_key) if isinstance(sa_key, str) else sa_key
        except json.JSONDecodeError as e:
            logger.error("GoogleWorkspace: Invalid service account key JSON: %s", e)
            return False

        self._client = httpx.AsyncClient(timeout=httpx.Timeout(self.config.timeout_seconds))

        try:
            # Use JWT assertion for Google OAuth (simplified - production uses google-auth lib)
            resp = await self._client.post(
                GOOGLE_AUTH_URL,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": self._build_jwt_assertion(),
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if resp.status_code == 200:
                data = resp.json()
                self._access_token = data.get("access_token")
                self._client.headers["Authorization"] = f"Bearer {self._access_token}"
                logger.info("GoogleWorkspace: Authentication successful")
                return True
            logger.error("GoogleWorkspace: Auth failed (HTTP %d): %s", resp.status_code, resp.text)
            return False
        except Exception as e:
            logger.error("GoogleWorkspace: Auth error: %s", e)
            return False

    def _build_jwt_assertion(self) -> str:
        """Build a JWT assertion for Google OAuth (simplified)."""
        return "placeholder_jwt_assertion"

    async def health_check(self) -> HealthCheckResult:
        if not self._client or not self._access_token:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            admin_user = self._delegated_admin or "admin"
            resp = await self._client.get(f"{GOOGLE_GMAIL_API}/users/{admin_user}/profile")
            return HealthCheckResult(
                healthy=resp.status_code == 200,
                connector_name=self.connector_name,
                latency_ms=resp.elapsed.total_seconds() * 1000,
                status=ConnectorStatus.ACTIVE if resp.status_code == 200 else ConnectorStatus.ERROR,
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error=str(e), status=ConnectorStatus.ERROR)

    async def execute_action(self, action: ConnectorAction, target: str, parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        params = parameters or {}
        if action == ConnectorAction.QUARANTINE_EMAIL:
            return await self._quarantine_email_gmail(target, params)
        elif action == ConnectorAction.SEARCH_MAILBOX:
            return await self._search_mailbox_gmail(target, params)
        elif action == ConnectorAction.DELETE_MESSAGE:
            return await self._delete_message_gmail(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _quarantine_email_gmail(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="quarantine_email", target=target, error="Not authenticated")
        try:
            user = params.get("user", self._delegated_admin or "admin")
            message_id = params.get("message_id", target)
            resp = await self._client.post(
                f"{GOOGLE_GMAIL_API}/users/{user}/messages/{message_id}/modify",
                json={"addLabelIds": ["SPAM", "TRASH"]},
            )
            success = resp.status_code == 200
            return ConnectorResult(
                success=success, action="quarantine_email", target=target,
                status_code=resp.status_code,
                message=f"Email quarantined (moved to SPAM/TRASH)" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="quarantine_email", target=target, error=str(e))

    async def _search_mailbox_gmail(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="search_mailbox", target=target, error="Not authenticated")
        try:
            user = params.get("user", target)
            query = params.get("query", "")
            resp = await self._client.get(
                f"{GOOGLE_GMAIL_API}/users/{user}/messages",
                params={"q": query, "maxResults": params.get("limit", 20)},
            )
            if resp.status_code == 200:
                messages = resp.json().get("messages", [])
                return ConnectorResult(
                    success=True, action="search_mailbox", target=target,
                    status_code=resp.status_code,
                    message=f"Found {len(messages)} messages" if messages else "No messages found",
                    data={"messages": messages, "count": len(messages)},
                )
            return ConnectorResult(success=False, action="search_mailbox", target=target, status_code=resp.status_code, error=resp.text)
        except Exception as e:
            return ConnectorResult(success=False, action="search_mailbox", target=target, error=str(e))

    async def _delete_message_gmail(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="delete_message", target=target, error="Not authenticated")
        try:
            user = params.get("user", self._delegated_admin or "admin")
            message_id = params.get("message_id", target)
            resp = await self._client.delete(f"{GOOGLE_GMAIL_API}/users/{user}/messages/{message_id}")
            success = resp.status_code == 204
            return ConnectorResult(
                success=success, action="delete_message", target=target,
                status_code=resp.status_code,
                message=f"Message permanently deleted" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="delete_message", target=target, error=str(e))

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        return ConnectorResult(success=False, action=f"rollback_{original_action.value}", target=target, error="Gmail rollback not supported")

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
