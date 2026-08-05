"""
PhishGuard AI – Microsoft 365 Connector
==========================================
Phase 12.5: Microsoft 365 Exchange Online security connector.

Actions:
  - QUARANTINE_EMAIL:    Move an email to quarantine
  - RELEASE_EMAIL:       Release an email from quarantine
  - SEARCH_MAILBOX:      Search for messages in a mailbox
  - DELETE_MESSAGE:      Delete an email message
  - RESET_USER_PASSWORD: Reset a user's password

Requires env vars:
  - PHISHGUARD_CONNECTOR_MICROSOFT365_TENANT_ID
  - PHISHGUARD_CONNECTOR_MICROSOFT365_CLIENT_ID
  - PHISHGUARD_CONNECTOR_MICROSOFT365_CLIENT_SECRET
"""

from __future__ import annotations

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


class Microsoft365Connector(BaseSecurityConnector):
    """Microsoft 365 Exchange Online security connector."""

    connector_name = "microsoft365"
    connector_type = ConnectorType.EMAIL
    provider = "Microsoft 365"
    supported_actions = [
        ConnectorAction.QUARANTINE_EMAIL,
        ConnectorAction.RELEASE_EMAIL,
        ConnectorAction.SEARCH_MAILBOX,
        ConnectorAction.DELETE_MESSAGE,
        ConnectorAction.RESET_USER_PASSWORD,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._tenant_id: Optional[str] = None
        self._client_id: Optional[str] = None
        self._client_secret: Optional[str] = None
        self._access_token: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._tenant_id = self._credentials.get("tenant_id")
        self._client_id = self._credentials.get("client_id")
        self._client_secret = self._credentials.get("client_secret")
        if not all([self._tenant_id, self._client_id, self._client_secret]):
            logger.error("M365: tenant_id, client_id, client_secret required")
            return False
        token_url = f"https://login.microsoftonline.com/{self._tenant_id}/oauth2/v2.0/token"
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(self.config.timeout_seconds))
        try:
            resp = await self._client.post(token_url, data={
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "scope": "https://graph.microsoft.com/.default",
            }, headers={"Content-Type": "application/x-www-form-urlencoded"})
            if resp.status_code == 200:
                data = resp.json()
                self._access_token = data.get("access_token")
                self._client = httpx.AsyncClient(
                    base_url="https://graph.microsoft.com/v1.0",
                    headers={"Authorization": f"Bearer {self._access_token}"},
                    timeout=httpx.Timeout(self.config.timeout_seconds),
                )
                logger.info("M365: Authentication successful")
                return True
            logger.error("M365: Auth failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("M365: Auth error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get("/organization")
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
            return await self._quarantine_email(target, params)
        elif action == ConnectorAction.RELEASE_EMAIL:
            return await self._release_email(target, params)
        elif action == ConnectorAction.SEARCH_MAILBOX:
            return await self._search_mailbox(target, params)
        elif action == ConnectorAction.DELETE_MESSAGE:
            return await self._delete_message(target, params)
        elif action == ConnectorAction.RESET_USER_PASSWORD:
            return await self._reset_password(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _get_user_id(self, email: str) -> Optional[str]:
        try:
            resp = await self._client.get(f"/users/{email}")
            if resp.status_code == 200:
                return resp.json().get("id")
        except Exception:
            pass
        return None

    async def _quarantine_email(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="quarantine_email", target=target, error="Not authenticated")
        try:
            message_id = params.get("message_id", target)
            resp = await self._client.post("/security/alerts/quarantine", json={
                "messageId": message_id,
                "reason": params.get("reason", "Phishing detected by PhishGuard AI"),
            })
            success = resp.status_code in (200, 201, 202)
            return ConnectorResult(
                success=success, action="quarantine_email", target=target,
                status_code=resp.status_code,
                message=f"Email quarantined: {message_id[:50]}" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="quarantine_email", target=target, error=str(e))

    async def _release_email(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="release_email", target=target, error="Not authenticated")
        try:
            message_id = params.get("message_id", target)
            resp = await self._client.post("/security/alerts/release", json={"messageId": message_id})
            success = resp.status_code in (200, 202)
            return ConnectorResult(
                success=success, action="release_email", target=target,
                status_code=resp.status_code,
                message=f"Email released: {message_id[:50]}" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="release_email", target=target, error=str(e))

    async def _search_mailbox(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="search_mailbox", target=target, error="Not authenticated")
        try:
            query = params.get("query", target)
            mailbox = params.get("mailbox", target)
            resp = await self._client.get(
                f"/users/{mailbox}/messages",
                params={"$search": f'"{query}"', "$top": params.get("limit", 20)},
            )
            if resp.status_code == 200:
                messages = resp.json().get("value", [])
                return ConnectorResult(
                    success=True, action="search_mailbox", target=target,
                    status_code=resp.status_code,
                    message=f"Found {len(messages)} messages matching '{query}'",
                    data={"messages": messages, "count": len(messages)},
                )
            return ConnectorResult(success=False, action="search_mailbox", target=target, status_code=resp.status_code, error=resp.text)
        except Exception as e:
            return ConnectorResult(success=False, action="search_mailbox", target=target, error=str(e))

    async def _delete_message(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="delete_message", target=target, error="Not authenticated")
        try:
            message_id = params.get("message_id", target)
            mailbox = params.get("mailbox")
            if not mailbox:
                return ConnectorResult(success=False, action="delete_message", target=target, error="mailbox parameter required")
            resp = await self._client.delete(f"/users/{mailbox}/messages/{message_id}")
            success = resp.status_code in (204, 200)
            return ConnectorResult(
                success=success, action="delete_message", target=target,
                status_code=resp.status_code,
                message=f"Message deleted from {mailbox}" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="delete_message", target=target, error=str(e))

    async def _reset_password(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="reset_password", target=target, error="Not authenticated")
        try:
            user_id = params.get("user_id") or await self._get_user_id(target)
            if not user_id:
                return ConnectorResult(success=False, action="reset_password", target=target, error=f"User '{target}' not found")
            temp_pwd = params.get("temporary_password", "PhishGuardReset2024!")
            resp = await self._client.patch(f"/users/{user_id}", json={
                "passwordProfile": {
                    "forceChangePasswordNextSignIn": True,
                    "password": temp_pwd,
                },
            })
            success = resp.status_code in (200, 204)
            return ConnectorResult(
                success=success, action="reset_password", target=target,
                status_code=resp.status_code,
                message=f"Password reset for {target}" if success else resp.text,
                data={"user": target, "temporary_password": temp_pwd},
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="reset_password", target=target, error=str(e))

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        reverse_map = {
            ConnectorAction.QUARANTINE_EMAIL: ConnectorAction.RELEASE_EMAIL,
            ConnectorAction.RELEASE_EMAIL: ConnectorAction.QUARANTINE_EMAIL,
        }
        reverse = reverse_map.get(original_action)
        if not reverse:
            return ConnectorResult(success=False, action=f"rollback_{original_action.value}", target=target, error="No rollback defined")
        return await self.execute_action(reverse, target)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
