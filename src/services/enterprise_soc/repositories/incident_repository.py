"""
PhishGuard AI – Incident Database Repository
==============================================
Phase 11: DB-backed incident/response workflow persistence.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.database.models_soc import SOCIncident
from src.services.enterprise_soc.repositories.base import BaseRepository

logger = logging.getLogger(__name__)


class IncidentDatabaseRepository(BaseRepository[SOCIncident]):
    """DB-backed incident repository for response workflow management."""

    def __init__(self, db: Optional[Session] = None) -> None:
        super().__init__(SOCIncident, db)

    def create_incident(
        self,
        name: str,
        target_domain: str = "",
        alert_id: Optional[str] = None,
        case_id: Optional[str] = None,
        actions: Optional[List[Dict[str, Any]]] = None,
    ) -> SOCIncident:
        """Create a new incident/response workflow."""
        return self.create(
            name=name,
            target_domain=target_domain,
            alert_id=alert_id,
            case_id=case_id,
            actions=self.json_encode(actions or []),
        )

    def add_action(self, incident_id: str, action: Dict[str, Any]) -> bool:
        """Add an action to an incident."""
        incident = self.get(incident_id)
        if not incident:
            return False
        actions = self.json_decode(incident.actions, [])
        actions.append(action)
        incident.actions = self.json_encode(actions)
        self.db.commit()
        return True

    def get_by_domain(self, domain: str) -> List[SOCIncident]:
        """Get incidents for a specific domain."""
        stmt = select(SOCIncident).where(SOCIncident.target_domain == domain)
        return list(self.db.execute(stmt).scalars().all())

    def get_by_alert(self, alert_id: str) -> Optional[SOCIncident]:
        """Get incident linked to an alert."""
        stmt = select(SOCIncident).where(SOCIncident.alert_id == alert_id)
        return self.db.execute(stmt).scalar_one_or_none()

    def get_workflow_stats(self) -> Dict[str, Any]:
        """Get workflow statistics."""
        incidents = self.get_all()
        all_actions = []
        for inc in incidents:
            all_actions.extend(self.json_decode(inc.actions, []))

        by_status = {}
        for inc in incidents:
            by_status[inc.status] = by_status.get(inc.status, 0) + 1

        by_action_type = {}
        for action in all_actions:
            at = action.get("action_type", "unknown")
            by_action_type[at] = by_action_type.get(at, 0) + 1

        by_action_status = {}
        for action in all_actions:
            as_ = action.get("status", "pending")
            by_action_status[as_] = by_action_status.get(as_, 0) + 1

        return {
            "total_workflows": len(incidents),
            "by_status": by_status,
            "total_actions": len(all_actions),
            "actions_by_type": by_action_type,
            "actions_by_status": by_action_status,
        }
