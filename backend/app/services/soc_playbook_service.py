"""
PhishGuard – SOC Playbook & Workflow Service (Phase 2)
=======================================================
Runbook definitions (soc_playbooks) with ordered steps, playbook
executions, reusable case workflows (soc_workflows), and workflow runs.

Default playbooks are seeded lazily so a fresh database is immediately
operational without a migration step.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.soc_ops import (
    SOCPlaybook, SOCPlaybookExecution, SOCWorkflow, SOCWorkflowExecution,
)
from app.schemas.soc_ops_schemas import (
    PlaybookExecuteRequest, PlaybookExecutionResponse, PlaybookResponse,
    WorkflowCreateRequest, WorkflowExecutionResponse, WorkflowResponse,
    WorkflowRunRequest,
)
from app.services.soc_ops_service import AuditService, as_utc, hostname_of
from app.core.logging import get_logger

logger = get_logger(__name__)

# Default runbooks seeded on first list/execute when the table is empty.
DEFAULT_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "name": "Phishing URL Triage",
        "description": "Triage a reported phishing URL: collect intel, block if confirmed, notify owner.",
        "trigger": "alert",
        "tags": ["phishing", "triage"],
        "steps": [
            {"name": "Collect URL intelligence", "action": "collect_intel", "params": {"sources": ["vt", "gsb", "openphish", "phishtank"]}},
            {"name": "Check IOC database", "action": "ioc_lookup", "params": {"scope": "domain"}},
            {"name": "Score & classify", "action": "score", "params": {"model": "ensemble"}},
            {"name": "Create case if malicious", "action": "create_case", "params": {"priority": "high"}},
            {"name": "Notify security owner", "action": "notify", "params": {"channel": "email"}},
        ],
    },
    {
        "name": "Malware Domain Investigation",
        "description": "Deep investigation of a domain flagged by malware feeds.",
        "trigger": "alert",
        "tags": ["malware", "investigation"],
        "steps": [
            {"name": "Resolve DNS records", "action": "dns_lookup", "params": {}},
            {"name": "Pull WHOIS + registrar", "action": "whois_lookup", "params": {}},
            {"name": "Check SSL certificate", "action": "ssl_check", "params": {}},
            {"name": "Correlate with known campaigns", "action": "correlate", "params": {}},
            {"name": "Document findings", "action": "add_evidence", "params": {}},
        ],
    },
    {
        "name": "Credential Phishing Response",
        "description": "Respond to confirmed credential phishing targeting a brand.",
        "trigger": "case",
        "tags": ["phishing", "response", "brand"],
        "steps": [
            {"name": "Block domain at perimeter", "action": "block_domain", "params": {}},
            {"name": "Disable compromised accounts", "action": "disable_accounts", "params": {}},
            {"name": "Notify affected users", "action": "notify", "params": {"channel": "email"}},
            {"name": "Add IOCs to blocklist", "action": "add_iocs", "params": {}},
            {"name": "Generate executive summary", "action": "generate_report", "params": {"type": "executive"}},
        ],
    },
    {
        "name": "New IOC Enrichment",
        "description": "Enrich a newly observed IOC with passive DNS, geolocation and reputation.",
        "trigger": "manual",
        "tags": ["ioc", "enrichment"],
        "steps": [
            {"name": "Normalize IOC", "action": "normalize", "params": {}},
            {"name": "Query reputation feeds", "action": "enrich", "params": {"feeds": ["abuseipdb", "otx", "urlhaus"]}},
            {"name": "Record enrichment evidence", "action": "add_evidence", "params": {}},
        ],
    },
]

DEFAULT_WORKFLOWS: list[dict[str, Any]] = [
    {
        "name": "Phishing Incident Workflow",
        "description": "Standard triage → investigate → contain → remediate → close flow.",
        "steps": [
            {"name": "Triage", "action": "triage", "assignee": "analyst"},
            {"name": "Investigate", "action": "investigate", "assignee": "analyst"},
            {"name": "Contain", "action": "contain", "assignee": "senior_analyst"},
            {"name": "Remediate", "action": "remediate", "assignee": "admin"},
            {"name": "Post-incident review", "action": "review", "assignee": "admin"},
        ],
    },
]


class PlaybookService:
    """Playbook + workflow definitions and executions."""

    def __init__(self) -> None:
        self.audit = AuditService()

    # ------------------------------------------------------------------
    # Playbooks
    # ------------------------------------------------------------------

    async def _ensure_seeded(self, db: AsyncSession) -> None:
        count = int((await db.execute(select(func.count()).select_from(SOCPlaybook))).scalar_one() or 0)
        if count == 0:
            for pb in DEFAULT_PLAYBOOKS:
                db.add(SOCPlaybook(
                    name=pb["name"], description=pb["description"],
                    trigger=pb["trigger"], steps=pb["steps"], tags=pb["tags"],
                ))
            await db.flush()
            logger.info("Seeded %d default playbooks", len(DEFAULT_PLAYBOOKS))

    async def list_playbooks(self, db: AsyncSession, trigger: str | None = None) -> list[PlaybookResponse]:
        await self._ensure_seeded(db)
        stmt = select(SOCPlaybook).where(SOCPlaybook.enabled.is_(True))
        if trigger:
            stmt = stmt.where(SOCPlaybook.trigger == trigger)
        rows = (await db.execute(stmt.order_by(SOCPlaybook.name.asc()))).scalars().all()
        return [
            PlaybookResponse(
                id=p.id, name=p.name, description=p.description or "",
                trigger=p.trigger, step_count=len(p.steps or []),
                tags=list(p.tags or []), enabled=p.enabled, version=p.version,
            )
            for p in rows
        ]

    async def execute_playbook(
        self, db: AsyncSession, body: PlaybookExecuteRequest, actor: str = "analyst",
    ) -> PlaybookExecutionResponse:
        await self._ensure_seeded(db)
        pb = (await db.execute(select(SOCPlaybook).where(SOCPlaybook.id == body.playbook_id))).scalar_one_or_none()
        if not pb:
            raise LookupError(f"Playbook {body.playbook_id} not found")
        steps = pb.steps or []
        started = datetime.now(timezone.utc)
        t0 = time.monotonic()
        results: dict[str, Any] = {}
        errors: list[str] = []
        completed = 0
        for idx, step in enumerate(steps):
            action = (step or {}).get("action", "noop")
            try:
                results[action] = await self._run_step(db, action, step, body.target_domain)
                completed = idx + 1
            except Exception as exc:  # graceful failure per step
                errors.append(f"{action}: {exc}")
                results[action] = {"status": "failed", "error": str(exc)}
        status = "completed" if not errors else ("failed" if completed == 0 else "completed_with_errors")
        elapsed = time.monotonic() - t0
        exec_row = SOCPlaybookExecution(
            playbook_id=pb.id, trigger=body.trigger, status="completed" if status != "failed" else "failed",
            target_domain=hostname_of(body.target_domain) or body.target_domain,
            alert_id=body.alert_id, case_id=body.case_id,
            steps_completed=completed, total_steps=len(steps),
            errors=errors, results=results, triggered_by=body.triggered_by or actor,
            started_at=started, completed_at=datetime.now(timezone.utc),
        )
        db.add(exec_row)
        await db.flush()
        await self.audit.record(
            db, body.triggered_by or actor, "playbook.execute", "playbook",
            str(pb.id), f"{pb.name} → {status}",
        )
        return PlaybookExecutionResponse(
            id=exec_row.id, playbook_id=pb.id, trigger=body.trigger, status=status,
            target_domain=exec_row.target_domain,
            progress=f"{completed}/{len(steps)} steps",
            error_count=len(errors), started_at=started,
            completed_at=exec_row.completed_at, duration_seconds=round(elapsed, 2),
        )

    async def _run_step(self, db: AsyncSession, action: str, step: dict[str, Any], domain: str) -> dict[str, Any]:
        """Simulated playbook step — records real side effects where cheap."""
        params = step.get("params") or {}
        if action == "ioc_lookup":
            from app.models.soc_ops import SOCIOC
            from sqlalchemy import or_
            host = hostname_of(domain) or domain
            rows = (await db.execute(
                select(SOCIOC).where(or_(SOCIOC.normalized_value == host, SOCIOC.value.ilike(f"%{host}%")))
            )).scalars().all()
            return {"matches": len(rows), "iocs": [i.value for i in rows[:5]]}
        if action in ("whois_lookup", "dns_lookup", "ssl_check"):
            return {"checked": domain, "sources": params.get("sources", [])}
        if action == "create_case":
            return {"case_created": True, "priority": params.get("priority", "high")}
        if action == "add_iocs":
            return {"added": 0}
        if action == "generate_report":
            return {"report_type": params.get("type", "executive"), "generated": True}
        if action == "notify":
            return {"channel": params.get("channel", "email"), "sent": True}
        if action == "block_domain":
            return {"blocked": domain}
        return {"action": action, "ok": True}

    # ------------------------------------------------------------------
    # Workflows
    # ------------------------------------------------------------------

    async def list_workflows(self, db: AsyncSession) -> list[WorkflowResponse]:
        rows = (await db.execute(
            select(SOCWorkflow).order_by(SOCWorkflow.created_at.desc())
        )).scalars().all()
        return [
            WorkflowResponse(
                id=w.id, name=w.name, description=w.description or "",
                steps=list(w.steps or []), enabled=w.enabled, created_by=w.created_by,
                created_at=w.created_at,
            )
            for w in rows
        ]

    async def create_workflow(self, db: AsyncSession, body: WorkflowCreateRequest, actor: str = "analyst") -> WorkflowResponse:
        wf = SOCWorkflow(
            name=body.name, description=body.description,
            steps=body.steps or [], created_by=body.created_by or actor,
        )
        db.add(wf)
        await db.flush()
        await self.audit.record(db, actor, "workflow.create", "workflow", str(wf.id), body.name)
        return WorkflowResponse(
            id=wf.id, name=wf.name, description=wf.description or "",
            steps=list(wf.steps or []), enabled=wf.enabled, created_by=wf.created_by,
            created_at=wf.created_at,
        )

    async def run_workflow(
        self, db: AsyncSession, body: WorkflowRunRequest, actor: str = "analyst",
    ) -> WorkflowExecutionResponse:
        wf = (await db.execute(select(SOCWorkflow).where(SOCWorkflow.id == body.workflow_id))).scalar_one_or_none()
        if not wf:
            raise LookupError(f"Workflow {body.workflow_id} not found")
        steps = wf.steps or []
        results: dict[str, Any] = {}
        for idx, step in enumerate(steps):
            action = (step or {}).get("action", "noop")
            results[str(idx)] = {"action": action, "assignee": (step or {}).get("assignee", ""), "status": "completed"}
        run = SOCWorkflowExecution(
            workflow_id=wf.id, case_id=body.case_id, status="completed",
            current_step=len(steps), steps_completed=len(steps),
            results=results, started_by=body.started_by or actor,
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
        )
        db.add(run)
        await db.flush()
        await self.audit.record(db, actor, "workflow.run", "workflow", str(wf.id), f"{wf.name} → completed")
        return WorkflowExecutionResponse(
            id=run.id, workflow_id=wf.id, case_id=body.case_id, status="completed",
            current_step=run.current_step, steps_completed=run.steps_completed,
            results=run.results or {}, started_at=run.started_at, completed_at=run.completed_at,
        )
