"""
PhishGuard AI – Enterprise SOC SQLAlchemy Models
=================================================
Phase 11: Production persistence layer for all SOC entities.

Models: SOCIOC, SOCAlert, SOCCase, SOCComment, SOCTask, SOCPlaybook,
SOCIncident, SOCHunt, SOCReport, SOCAuditLog, SOCEntity, SOCRelationship.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index,
    Integer, String, Text, JSON,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.database.database import Base


# ── Helpers ──────────────────────────────────────────────────────────────────

def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ════════════════════════════════════════════════════════════════════════════
# 1. SOC IOC — Persistent Indicator of Compromise
# ════════════════════════════════════════════════════════════════════════════


class SOCIOC(Base):
    __tablename__ = "soc_iocs"
    __table_args__ = (
        Index("ix_soc_iocs_type", "ioc_type"),
        Index("ix_soc_iocs_severity", "severity"),
        Index("ix_soc_iocs_source", "source"),
        Index("ix_soc_iocs_hash", "ioc_hash", unique=True),
        Index("ix_soc_iocs_last_seen", "last_seen"),
        Index("ix_soc_iocs_value_type", "ioc_type", "normalized_value"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    # No index=True here: the explicit Index("ix_soc_iocs_type", "ioc_type")
    # and Index("ix_soc_iocs_value_type", ...) in __table_args__ already
    # cover this column — index=True would add a redundant index.
    ioc_type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False)
    ioc_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="")

    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    times_observed: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")   # JSON array
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    properties: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="[]")    # JSON array
    confidence_history: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array

    related_campaigns: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    related_threat_actors: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    related_infrastructure: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    # Relationships
    alert_links: Mapped[list["SOCAlertIOCLink"]] = relationship(back_populates="ioc", cascade="all, delete-orphan")


# ════════════════════════════════════════════════════════════════════════════
# 2. SOC Alert
# ════════════════════════════════════════════════════════════════════════════


class SOCAlert(Base):
    __tablename__ = "soc_alerts"
    __table_args__ = (
        Index("ix_soc_alerts_status", "status"),
        Index("ix_soc_alerts_priority", "priority"),
        Index("ix_soc_alerts_source", "source"),
        Index("ix_soc_alerts_domain", "domain"),
        Index("ix_soc_alerts_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="warning")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)

    domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    case_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("soc_cases.id", ondelete="SET NULL"), nullable=True)

    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False, default="")

    status: Mapped[str] = mapped_column(String(20), nullable=False, default="new")
    ttl_hours: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, default=168)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledged_by: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    resolved_by: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    resolution_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")

    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array

    # Relationships
    ioc_links: Mapped[list["SOCAlertIOCLink"]] = relationship(back_populates="alert", cascade="all, delete-orphan")


class SOCAlertIOCLink(Base):
    __tablename__ = "soc_alert_ioc_links"
    __table_args__ = (
        Index("ix_soc_alert_ioc_alert", "alert_id"),
        Index("ix_soc_alert_ioc_ioc", "ioc_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_alerts.id", ondelete="CASCADE"), nullable=False)
    ioc_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_iocs.id", ondelete="CASCADE"), nullable=False)

    alert: Mapped["SOCAlert"] = relationship(back_populates="ioc_links")
    ioc: Mapped["SOCIOC"] = relationship(back_populates="alert_links")


# ════════════════════════════════════════════════════════════════════════════
# 3. SOC Case
# ════════════════════════════════════════════════════════════════════════════


class SOCCase(Base):
    __tablename__ = "soc_cases"
    __table_args__ = (
        Index("ix_soc_cases_status", "status"),
        Index("ix_soc_cases_priority", "priority"),
        Index("ix_soc_cases_owner", "owner"),
        Index("ix_soc_cases_created", "created_at"),
        Index("ix_soc_cases_updated", "updated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    owner: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    analysts: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")     # JSON array

    domains: Mapped[str] = mapped_column(Text, nullable=False, default="[]")        # JSON array
    iocs: Mapped[str] = mapped_column(Text, nullable=False, default="[]")          # JSON array
    threat_actors: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    campaigns: Mapped[str] = mapped_column(Text, nullable=False, default="[]")      # JSON array
    infrastructure: Mapped[str] = mapped_column(Text, nullable=False, default="[]") # JSON array

    resolution: Mapped[str] = mapped_column(Text, nullable=False, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    notes: Mapped[list["SOCCaseNote"]] = relationship(back_populates="case", cascade="all, delete-orphan")
    tasks: Mapped[list["SOCCaseTask"]] = relationship(back_populates="case", cascade="all, delete-orphan")
    evidence_items: Mapped[list["SOCCaseEvidence"]] = relationship(back_populates="case", cascade="all, delete-orphan")
    history: Mapped[list["SOCCaseHistory"]] = relationship(back_populates="case", cascade="all, delete-orphan")


class SOCCaseNote(Base):
    __tablename__ = "soc_case_notes"
    __table_args__ = (
        Index("ix_soc_case_notes_case", "case_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_cases.id", ondelete="CASCADE"), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    author: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    case: Mapped["SOCCase"] = relationship(back_populates="notes")


class SOCCaseTask(Base):
    __tablename__ = "soc_case_tasks"
    __table_args__ = (
        Index("ix_soc_case_tasks_case", "case_id"),
        Index("ix_soc_case_tasks_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_cases.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    assigned_to: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    due_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    case: Mapped["SOCCase"] = relationship(back_populates="tasks")


class SOCCaseEvidence(Base):
    __tablename__ = "soc_case_evidence"
    __table_args__ = (
        Index("ix_soc_case_evidence_case", "case_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_cases.id", ondelete="CASCADE"), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    value: Mapped[str] = mapped_column(Text, nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    integrity_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array

    case: Mapped["SOCCase"] = relationship(back_populates="evidence_items")


class SOCCaseHistory(Base):
    __tablename__ = "soc_case_history"
    __table_args__ = (
        Index("ix_soc_case_history_case", "case_id"),
        Index("ix_soc_case_history_timestamp", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_cases.id", ondelete="CASCADE"), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    previous_state: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    new_state: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    case: Mapped["SOCCase"] = relationship(back_populates="history")


# ════════════════════════════════════════════════════════════════════════════
# 4. SOC Playbook
# ════════════════════════════════════════════════════════════════════════════


class SOCPlaybook(Base):
    __tablename__ = "soc_playbooks"
    __table_args__ = (
        Index("ix_soc_playbooks_trigger", "trigger"),
        Index("ix_soc_playbooks_enabled", "enabled"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    trigger: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    steps: Mapped[str] = mapped_column(Text, nullable=False, default="[]")   # JSON array
    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")    # JSON array
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class SOCPlaybookExecution(Base):
    __tablename__ = "soc_playbook_executions"
    __table_args__ = (
        Index("ix_soc_pb_exec_playbook", "playbook_id"),
        Index("ix_soc_pb_exec_status", "status"),
        Index("ix_soc_pb_exec_started", "started_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    playbook_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_playbooks.id", ondelete="CASCADE"), nullable=False)
    trigger: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="running")
    target_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    alert_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    case_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    steps_completed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_steps: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    errors: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    results: Mapped[str] = mapped_column(Text, nullable=False, default="{}") # JSON dict
    triggered_by: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# ════════════════════════════════════════════════════════════════════════════
# 5. SOC Incident / Response Workflow
# ════════════════════════════════════════════════════════════════════════════


class SOCIncident(Base):
    __tablename__ = "soc_incidents"
    __table_args__ = (
        Index("ix_soc_incidents_status", "status"),
        Index("ix_soc_incidents_domain", "target_domain"),
        Index("ix_soc_incidents_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    alert_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    case_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    target_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    actions: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


# ════════════════════════════════════════════════════════════════════════════
# 6. SOC Hunt (Saved Threat Hunting Queries)
# ════════════════════════════════════════════════════════════════════════════


class SOCHunt(Base):
    __tablename__ = "soc_hunts"
    __table_args__ = (
        Index("ix_soc_hunts_creator", "created_by"),
        Index("ix_soc_hunts_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    query_type: Mapped[str] = mapped_column(String(32), nullable=False, default="domain")
    raw_query: Mapped[str] = mapped_column(Text, nullable=False, default="")
    filters: Mapped[str] = mapped_column(Text, nullable=False, default="{}")    # JSON dict
    boolean_expression: Mapped[str] = mapped_column(Text, nullable=False, default="")
    time_filter_hours: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")       # JSON array
    created_by: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_run: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    run_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    scheduled_interval_minutes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)


# ════════════════════════════════════════════════════════════════════════════
# 7. SOC Report
# ════════════════════════════════════════════════════════════════════════════


class SOCReport(Base):
    __tablename__ = "soc_reports"
    __table_args__ = (
        Index("ix_soc_reports_type", "report_type"),
        Index("ix_soc_reports_generated", "generated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    report_type: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    data: Mapped[str] = mapped_column(Text, nullable=False, default="{}")   # JSON dict
    generated_by: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="json")


# ════════════════════════════════════════════════════════════════════════════
# 8. SOC Audit Log
# ════════════════════════════════════════════════════════════════════════════


class SOCAuditLog(Base):
    __tablename__ = "soc_audit_logs"
    __table_args__ = (
        Index("ix_soc_audit_actor", "actor"),
        Index("ix_soc_audit_action", "action"),
        Index("ix_soc_audit_target", "target_type", "target_id"),
        Index("ix_soc_audit_timestamp", "timestamp"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    integrity_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")


# ════════════════════════════════════════════════════════════════════════════
# 10. SOC Agent Decision — Autonomous AI SOC Analyst decisions
# ════════════════════════════════════════════════════════════════════════════


class SOCAgentDecision(Base):
    __tablename__ = "soc_agent_decisions"
    __table_args__ = (
        Index("ix_soc_agent_decisions_event", "event_id"),
        Index("ix_soc_agent_decisions_type", "event_type"),
        Index("ix_soc_agent_decisions_decision", "decision"),
        Index("ix_soc_agent_decisions_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    decision: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    action_taken: Mapped[str] = mapped_column(String(32), nullable=False, default="log_only")
    analyst_feedback: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


# ════════════════════════════════════════════════════════════════════════════
# 11. SOC Investigation — Autonomous investigation report
# ════════════════════════════════════════════════════════════════════════════


class SOCInvestigation(Base):
    __tablename__ = "soc_investigations"
    __table_args__ = (
        Index("ix_soc_investigations_status", "status"),
        Index("ix_soc_investigations_risk", "risk_score"),
        Index("ix_soc_investigations_event", "event_id"),
        Index("ix_soc_investigations_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    decision_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    root_cause: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    case_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCInvestigationEvidence(Base):
    __tablename__ = "soc_investigation_evidence"
    __table_args__ = (
        Index("ix_soc_inv_evidence_investigation", "investigation_id"),
        Index("ix_soc_inv_evidence_source", "source"),
        Index("ix_soc_inv_evidence_type", "evidence_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    data: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCAttackPath(Base):
    __tablename__ = "soc_attack_paths"
    __table_args__ = (
        Index("ix_soc_attack_paths_investigation", "investigation_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    source_entity: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    target_entity: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    relationship: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


# ════════════════════════════════════════════════════════════════════════════
# 12. SOC Security Reasoning — AI reasoning report
# ════════════════════════════════════════════════════════════════════════════


class SOCSecurityReasoning(Base):
    __tablename__ = "soc_security_reasoning"
    __table_args__ = (
        Index("ix_soc_reasoning_investigation", "investigation_id"),
        Index("ix_soc_reasoning_category", "attack_category"),
        Index("ix_soc_reasoning_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    threat_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    attack_category: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    attack_techniques: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCAIRecommendation(Base):
    __tablename__ = "soc_ai_recommendations"
    __table_args__ = (
        Index("ix_soc_recommendations_reasoning", "reasoning_id"),
        Index("ix_soc_recommendations_priority", "priority"),
        Index("ix_soc_recommendations_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    reasoning_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    action: Mapped[str] = mapped_column(Text, nullable=False, default="")
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="investigation")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")


# ════════════════════════════════════════════════════════════════════════════
# 13. SOC Response Action — SOAR response actions (Phase 12.4)
# ════════════════════════════════════════════════════════════════════════════


class SOCResponseAction(Base):
    __tablename__ = "soc_response_actions"
    __table_args__ = (
        Index("ix_soc_resp_actions_reasoning", "reasoning_id"),
        Index("ix_soc_resp_actions_type", "action_type"),
        Index("ix_soc_resp_actions_status", "status"),
        Index("ix_soc_resp_actions_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    reasoning_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    action_type: Mapped[str] = mapped_column(String(32), nullable=False, default="notify_analyst")
    target: Mapped[str] = mapped_column(Text, nullable=False, default="")
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    approval_status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    reasoning: Mapped[str] = mapped_column(Text, nullable=False, default="")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class SOCResponseExecution(Base):
    __tablename__ = "soc_response_executions"
    __table_args__ = (
        Index("ix_soc_resp_exec_response", "response_id"),
        Index("ix_soc_resp_exec_status", "status"),
        Index("ix_soc_resp_exec_started", "started_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    response_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    steps: Mapped[str] = mapped_column(Text, nullable=False, default="[]")     # JSON array
    results: Mapped[str] = mapped_column(Text, nullable=False, default="{}")   # JSON dict
    execution_time_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    rollback_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    errors: Mapped[str] = mapped_column(Text, nullable=False, default="[]")    # JSON array


class SOCResponseApproval(Base):
    __tablename__ = "soc_response_approvals"
    __table_args__ = (
        Index("ix_soc_resp_approval_response", "response_id"),
        Index("ix_soc_resp_approval_action", "action_id"),
        Index("ix_soc_resp_approval_timestamp", "timestamp"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    response_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    action_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    approver_role: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    decision: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


# ════════════════════════════════════════════════════════════════════════════
# 14. SOC Security Connector — Phase 12.5
# ════════════════════════════════════════════════════════════════════════════


class SOCSecurityConnector(Base):
    __tablename__ = "soc_security_connectors"
    __table_args__ = (
        Index("ix_soc_sec_connector_name", "name"),
        Index("ix_soc_sec_connector_type", "connector_type"),
        Index("ix_soc_sec_connector_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    connector_type: Mapped[str] = mapped_column(String(32), nullable=False)
    provider: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="inactive")
    config_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON
    supported_actions: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0.0")
    # Health tracking (Phase 12.6)
    last_health_check_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    total_health_checks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    successful_health_checks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_health_checks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    availability_pct: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    # Relationships
    executions: Mapped[list["SOCSecurityConnectorExecution"]] = relationship(
        back_populates="connector", cascade="all, delete-orphan",
    )
    credentials: Mapped[list["SOCSecurityConnectorCredential"]] = relationship(
        back_populates="connector", cascade="all, delete-orphan",
    )
    health_records: Mapped[list["SOCSecurityConnectorHealth"]] = relationship(
        back_populates="connector", cascade="all, delete-orphan",
    )
    audit_records: Mapped[list["SOCSecurityConnectorAudit"]] = relationship(
        back_populates="connector", cascade="all, delete-orphan",
    )


class SOCSecurityConnectorCredential(Base):
    __tablename__ = "soc_security_connector_credentials"
    __table_args__ = (
        Index("ix_soc_sec_cred_connector", "connector_id"),
        Index("ix_soc_sec_cred_key", "credential_key"),
        Index("ix_soc_sec_cred_rotated", "rotated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    connector_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_security_connectors.id", ondelete="CASCADE"), nullable=False)
    credential_key: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_value: Mapped[str] = mapped_column(Text, nullable=False, default="")
    provider_type: Mapped[str] = mapped_column(String(32), nullable=False, default="fernet")  # fernet, vault, env
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    rotated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    # Relationship
    connector: Mapped["SOCSecurityConnector"] = relationship(back_populates="credentials")


class SOCSecurityConnectorExecution(Base):
    __tablename__ = "soc_security_connector_executions"
    __table_args__ = (
        Index("ix_soc_sec_exec_connector", "connector_id"),
        Index("ix_soc_sec_exec_status", "status"),
        Index("ix_soc_sec_exec_created", "created_at"),
        Index("ix_soc_sec_exec_action", "action"),
        Index("ix_soc_sec_exec_risk", "risk_level"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    connector_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("soc_security_connectors.id", ondelete="CASCADE"), nullable=True)
    connector_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    user_role: Mapped[str] = mapped_column(String(32), nullable=False, default="")  # Who requested
    approval_status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    request: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON
    response: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_ref: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    integrity_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")  # Hash chain
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")  # Previous record hash
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    approved_by: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationship
    connector: Mapped["SOCSecurityConnector"] = relationship(back_populates="executions")


# ════════════════════════════════════════════════════════════════════════════
# 15. SOC Security Connector Health — Phase 12.6
# ════════════════════════════════════════════════════════════════════════════


class SOCSecurityConnectorHealth(Base):
    __tablename__ = "soc_security_connector_health"
    __table_args__ = (
        Index("ix_soc_sec_health_connector", "connector_id"),
        Index("ix_soc_sec_health_checked", "checked_at"),
        Index("ix_soc_sec_health_status", "health_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    connector_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_security_connectors.id", ondelete="CASCADE"), nullable=False)
    health_status: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    failure_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    authenticated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    # Relationship
    connector: Mapped["SOCSecurityConnector"] = relationship(back_populates="health_records")


# ════════════════════════════════════════════════════════════════════════════
# 16. SOC Security Connector Audit — Phase 12.6 (immutable audit trail)
# ════════════════════════════════════════════════════════════════════════════


class SOCSecurityConnectorAudit(Base):
    __tablename__ = "soc_security_connector_audit"
    __table_args__ = (
        Index("ix_soc_sec_audit_connector", "connector_id"),
        Index("ix_soc_sec_audit_action", "action"),
        Index("ix_soc_sec_audit_timestamp", "timestamp"),
        Index("ix_soc_sec_audit_user", "user_role"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    connector_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("soc_security_connectors.id", ondelete="CASCADE"), nullable=True)
    user_role: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    user_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    connector_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    approval_status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    result: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    integrity_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    # Relationship
    connector: Mapped["SOCSecurityConnector"] = relationship(back_populates="audit_records")


# ════════════════════════════════════════════════════════════════════════════
# 9. SOC Entity (Generic graph entity)
# ════════════════════════════════════════════════════════════════════════════


class SOCEntity(Base):
    __tablename__ = "soc_entities"
    __table_args__ = (
        Index("ix_soc_entities_type", "entity_type"),
        Index("ix_soc_entities_name", "entity_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_name: Mapped[str] = mapped_column(String(255), nullable=False)
    properties: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


# ════════════════════════════════════════════════════════════════════════════
# 17. SOC Brain — Phase 16: Autonomous SOC Brain tables
# ════════════════════════════════════════════════════════════════════════════


class SOCDecision(Base):
    """
    A decision made by the SOC Brain.

    Every decision includes confidence, reasoning, supporting evidence,
    expected outcome, and alternative options.
    """
    __tablename__ = "soc_brain_decisions"
    __table_args__ = (
        Index("ix_soc_brain_decisions_type", "decision_type"),
        Index("ix_soc_brain_decisions_status", "status"),
        Index("ix_soc_brain_decisions_priority", "priority"),
        Index("ix_soc_brain_decisions_created", "created_at"),
        Index("ix_soc_brain_decisions_source", "source_type", "source_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    decision_type: Mapped[str] = mapped_column(String(32), nullable=False)  # investigate, ignore, correlate, escalate, hunt, contain, block, notify, close
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")  # pending, approved, executed, rejected, failed
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")

    # Source (what triggered this decision)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, default="")  # alert, hunt, campaign, investigation, prediction, recommendation
    source_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    source_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Decision details
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False, default="")
    supporting_evidence: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    expected_outcome: Mapped[str] = mapped_column(Text, nullable=False, default="")
    alternative_options: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array

    # Priority scores
    incident_priority: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    campaign_priority: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    business_priority: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    threat_priority: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    response_priority: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    global_priority: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    # Execution
    action_taken: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    executed_by: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")  # success, failure, partial, pending

    # Governance
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    approved_by: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    governance_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class SOCTask(Base):
    """
    A task scheduled by the SOC Brain.
    Coordinates investigations, threat hunts, SOAR playbooks,
    connector jobs, reporting, prediction refresh, and more.
    """
    __tablename__ = "soc_brain_tasks"
    __table_args__ = (
        Index("ix_soc_brain_tasks_status", "status"),
        Index("ix_soc_brain_tasks_type", "task_type"),
        Index("ix_soc_brain_tasks_priority", "priority"),
        Index("ix_soc_brain_tasks_scheduled", "scheduled_at"),
        Index("ix_soc_brain_tasks_owner", "owner"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    task_type: Mapped[str] = mapped_column(String(32), nullable=False)  # investigation, hunt, playbook, connector, report, prediction, campaign_update, graph_update
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")  # pending, running, completed, failed, cancelled
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Scheduling
    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    deadline_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Dependencies
    depends_on: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array of task IDs
    decision_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)

    # Execution
    owner: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    config: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    result: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    errors: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=3)

    # Resource tracking
    estimated_cost: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    actual_cost: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    estimated_duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    actual_duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class SOCBrainMemory(Base):
    """
    Persistent memory for the SOC Brain.
    Stores learned patterns, correlations, and historical context.
    """
    __tablename__ = "soc_brain_memory"
    __table_args__ = (
        Index("ix_soc_brain_memory_key", "memory_key"),
        Index("ix_soc_brain_memory_type", "memory_type"),
        Index("ix_soc_brain_memory_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    memory_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    memory_type: Mapped[str] = mapped_column(String(32), nullable=False, default="pattern")  # pattern, insight, correlation, lesson, metric
    data: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ttl_hours: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class SOCBrainMetrics(Base):
    """
    Time-series metrics for the SOC Brain observability.
    """
    __tablename__ = "soc_brain_metrics"
    __table_args__ = (
        Index("ix_soc_brain_metrics_name", "metric_name"),
        Index("ix_soc_brain_metrics_timestamp", "timestamp"),
        Index("ix_soc_brain_metrics_type", "metric_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    metric_name: Mapped[str] = mapped_column(String(128), nullable=False)
    metric_type: Mapped[str] = mapped_column(String(32), nullable=False)  # gauge, counter, histogram, timing
    value: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    labels: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict of labels
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCPolicy(Base):
    """
    Policy-as-Code for the SOC Brain.
    Defines automation levels, approval gates, and risk tolerances.
    """
    __tablename__ = "soc_brain_policies"
    __table_args__ = (
        Index("ix_soc_brain_policies_name", "policy_name", unique=True),
        Index("ix_soc_brain_policies_enabled", "enabled"),
        Index("ix_soc_brain_policies_priority", "priority"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    policy_type: Mapped[str] = mapped_column(String(32), nullable=False, default="automation")  # automation, approval, risk, notification, escalation
    rules: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array of rule objects
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class SOCFeedback(Base):
    """
    Feedback on SOC Brain decisions for continuous learning.
    """
    __tablename__ = "soc_brain_feedback"
    __table_args__ = (
        Index("ix_soc_brain_feedback_decision", "decision_id"),
        Index("ix_soc_brain_feedback_source", "source"),
        Index("ix_soc_brain_feedback_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    decision_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="analyst")  # analyst, system, soar, executive
    feedback_type: Mapped[str] = mapped_column(String(32), nullable=False, default="correctness")  # correctness, timeliness, appropriateness, outcome
    rating: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # -2 to +2
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCGovernance(Base):
    """
    Immutable governance record for every autonomous action.
    Tracks who initiated, why, what evidence, confidence, outcome,
    and rollback capability.
    """
    __tablename__ = "soc_brain_governance"
    __table_args__ = (
        Index("ix_soc_brain_gov_action", "action_type"),
        Index("ix_soc_brain_gov_initiator", "initiator"),
        Index("ix_soc_brain_gov_timestamp", "timestamp"),
        Index("ix_soc_brain_gov_decision", "decision_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    decision_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)  # investigate, contain, block, notify, escalate, etc.
    initiator: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    initiator_type: Mapped[str] = mapped_column(String(32), nullable=False, default="system")  # system, analyst, policy, automated
    reasoning: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")  # pending, success, failure, partial, rolled_back
    outcome_details: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    rollback_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rollback_performed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rollback_outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="")
    policy_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    integrity_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")


# ════════════════════════════════════════════════════════════════════════════
# 18. SOC Multi-Agent — Phase 17 tables
# ════════════════════════════════════════════════════════════════════════════


class SOCAgent(Base):
    """Registered multi-agent instance."""
    __tablename__ = "soc_agents"
    __table_args__ = (
        Index("ix_soc_agents_type", "agent_type"),
        Index("ix_soc_agents_status", "status"),
        Index("ix_soc_agents_heartbeat", "last_heartbeat"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0.0")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="idle")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    capabilities: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    total_tasks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    successful_tasks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_tasks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    avg_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    avg_cost: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    max_load: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    current_load: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_heartbeat: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class SOCAgentTask(Base):
    """A task assigned to a multi-agent."""
    __tablename__ = "soc_agent_tasks"
    __table_args__ = (
        Index("ix_soc_agent_tasks_status", "status"),
        Index("ix_soc_agent_tasks_agent", "assigned_agent_id"),
        Index("ix_soc_agent_tasks_plan", "plan_id"),
        Index("ix_soc_agent_tasks_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    plan_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    step_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    capability: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    assigned_agent_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")  # pending, leased, running, completed, failed, dead_letter
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    depends_on: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    result: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class SOCAgentConsensus(Base):
    """Consensus result from multi-agent debate."""
    __tablename__ = "soc_agent_consensus"
    __table_args__ = (
        Index("ix_soc_agent_consensus_topic", "topic"),
        Index("ix_soc_agent_consensus_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    topic: Mapped[str] = mapped_column(String(255), nullable=False)
    primary_recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    consensus_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    agreement_level: Mapped[str] = mapped_column(String(20), nullable=False, default="inconclusive")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    participating_agents: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    opinions: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    minority_opinions: Mapped[str] = mapped_column(Text, nullable=False, default="[]")  # JSON array
    conflict_analysis: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCAgentMetrics(Base):
    """Time-series metrics for multi-agent system."""
    __tablename__ = "soc_agent_metrics"
    __table_args__ = (
        Index("ix_soc_agent_metrics_name", "metric_name"),
        Index("ix_soc_agent_metrics_timestamp", "timestamp"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    metric_name: Mapped[str] = mapped_column(String(128), nullable=False)
    metric_type: Mapped[str] = mapped_column(String(32), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    value: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    labels: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCAgentMemory(Base):
    """Multi-agent shared memory entry."""
    __tablename__ = "soc_agent_memory"
    __table_args__ = (
        Index("ix_soc_agent_memory_type", "context_type"),
        Index("ix_soc_agent_memory_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    context_type: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    data: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=3600)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class SOCAgentHealth(Base):
    """Multi-agent health records."""
    __tablename__ = "soc_agent_health"
    __table_args__ = (
        Index("ix_soc_agent_health_agent", "agent_id"),
        Index("ix_soc_agent_health_status", "status"),
        Index("ix_soc_agent_health_timestamp", "timestamp"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(String(36), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="healthy")
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SOCRelationship(Base):
    __tablename__ = "soc_relationships"
    __table_args__ = (
        Index("ix_soc_rels_source", "source_entity_id"),
        Index("ix_soc_rels_target", "target_entity_id"),
        Index("ix_soc_rels_type", "relationship_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    source_entity_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_entities.id", ondelete="CASCADE"), nullable=False)
    target_entity_id: Mapped[str] = mapped_column(String(36), ForeignKey("soc_entities.id", ondelete="CASCADE"), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    properties: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # JSON dict
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)
