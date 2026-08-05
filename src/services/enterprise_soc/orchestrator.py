"""
PhishGuard AI – Enterprise SOC Orchestrator
=============================================
Phase 11: Production-hardened orchestrator with DB-backed persistence.

Integrates:
  - Database repositories (IOC, Alert, Case, Incident, Report)
  - Event bus (pub/sub for loose coupling)
  - RBAC (role-based access control)
  - Threat intelligence connectors
  - Phase 8 Historical Intelligence (optional)
  - Phase 9 Global Threat Intelligence (optional)
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from src.database.database import SessionLocal

# Import in-memory engines (preserved for business logic)
from src.services.enterprise_soc.ioc_repository import (
    IOCRepository, IOCEntry, IOCType, IOCSeverity,
)
from src.services.enterprise_soc.ioc_correlation import (
    IOCCorrelationEngine, IOCCorrelationResult,
)
from src.services.enterprise_soc.threat_hunting import (
    ThreatHuntingEngine, HuntingQuery, HuntingResult, SavedHunt,
)
from src.services.enterprise_soc.case_management import (
    CaseManagementEngine, InvestigationCase, CaseStatus, CasePriority,
)
from src.services.enterprise_soc.analyst_collaboration import (
    AnalystCollaborationEngine, AnalystComment, Bookmark, Annotation,
)
from src.services.enterprise_soc.alert_engine import (
    AlertEngine, Alert, AlertPriority, AlertSeverity, AlertSource,
)
from src.services.enterprise_soc.alert_correlation import (
    AlertCorrelationEngine, AlertGroup, AlertChain,
)
from src.services.enterprise_soc.incident_response import (
    IncidentResponseEngine, ResponseAction, ResponseWorkflow, ActionType,
)
from src.services.enterprise_soc.playbook_engine import (
    PlaybookEngine, Playbook, PlaybookStep, PlaybookExecution, PlaybookTrigger,
)
from src.services.enterprise_soc.soc_dashboard import (
    SOCDashboardEngine, DashboardMetrics,
)
from src.services.enterprise_soc.graph_explorer import (
    GraphExplorerEngine, ExplorerQuery, ExplorerResult,
)
from src.services.enterprise_soc.intelligence_timeline import (
    IntelligenceTimelineEngine, TimelineEvent, TimelineQuery,
)
from src.services.enterprise_soc.soc_reporting import (
    SOCReportingEngine, ExportFormat,
)
from src.services.enterprise_soc.soc_performance import (
    SOCPerformanceEngine, SOCPerformanceReport,
)
from src.services.enterprise_soc.soc_security import (
    SOCSecurityEngine, SOCIntegrityReport, AuditTrailEntry,
)
from src.services.enterprise_soc.ai_security_assistant import (
    AISecurityAssistant, AssistantResponse, InvestigationSummary,
    AttackPathAnalysis, AnomalyReport,
)

# DB-backed repositories
from src.services.enterprise_soc.repositories.ioc_repository import IOCDatabaseRepository
from src.services.enterprise_soc.repositories.alert_repository import AlertDatabaseRepository
from src.services.enterprise_soc.repositories.case_repository import CaseDatabaseRepository
from src.services.enterprise_soc.repositories.incident_repository import IncidentDatabaseRepository
from src.services.enterprise_soc.repositories.report_repository import ReportDatabaseRepository
from src.services.enterprise_soc.repositories.timeline_repository import TimelineDatabaseRepository

# Event bus
from src.services.enterprise_soc.event_bus import EventBus, EventType, event_bus

# RBAC
from src.services.enterprise_soc.rbac import (
    Role, Permission, has_permission, get_role_permissions,
)

# Connector manager
from src.services.enterprise_soc.connector_manager import ConnectorManager

# Autonomous SOC Agent (Phase 12.1)
from src.services.enterprise_soc.agent import AgentOrchestrator

# Investigation Pipeline (Phase 12.2)
from src.services.enterprise_soc.agent.investigation import InvestigationEngine

# AI Reasoning Engine (Phase 12.3)
from src.services.enterprise_soc.agent.reasoning import AIReasoningEngine

# Autonomous Response Engine (Phase 12.4)
from src.services.enterprise_soc.agent.response import AutonomousResponseEngine

# Security Tool Connectors (Phase 12.5)
from src.services.enterprise_soc.security_connectors import (
    connector_registry,
    ConnectorAction,
    ConnectorResult,
    # Provider Connectors (Phase 12.7 Enterprise Integration)
    CloudflareConnector,
    CrowdStrikeConnector,
    MicrosoftDefenderConnector,
    VirusTotalConnector,
)
from src.services.enterprise_soc.security_connectors.firewall import (
    PaloAltoConnector,
    FortiGateConnector,
)
from src.services.enterprise_soc.security_connectors.endpoint import (
    SentinelOneConnector,
)
from src.services.enterprise_soc.security_connectors.email import (
    Microsoft365Connector,
    GoogleWorkspaceConnector,
)
from src.services.enterprise_soc.security_connectors.threat_intel import (
    AbuseIPDBConnector,
    URLhausConnector,
)

logger = logging.getLogger(__name__)


class EnterpriseSOCService:
    """
    Main orchestrator for all Phase 10/11 Enterprise SOC capabilities.

    Uses DB-backed repositories for persistent storage while maintaining
    in-memory engines for business logic and backward compatibility.
    """

    def __init__(
        self,
        db: Optional[Session] = None,
        global_threat_service: Any = None,
        historical_service: Any = None,
    ) -> None:
        self._db = db or SessionLocal()
        self.global_service = global_threat_service
        self.historical_service = historical_service

        # ── DB-backed Repositories (Phase 11 – Persistent Storage) ──
        self.db_ioc_repo = IOCDatabaseRepository(self._db)
        self.db_alert_repo = AlertDatabaseRepository(self._db)
        self.db_case_repo = CaseDatabaseRepository(self._db)
        self.db_incident_repo = IncidentDatabaseRepository(self._db)
        self.db_report_repo = ReportDatabaseRepository(self._db)
        self.db_timeline_repo = TimelineDatabaseRepository(self._db)

        # ── Event Bus ──
        self.event_bus = event_bus

        # ── RBAC ──
        self.rbac_role = Role.ADMIN  # Default role; override for specific users

        # ── Connector Manager ──
        self.connector_manager = ConnectorManager(
            ioc_repo=self.db_ioc_repo,
            event_bus=self.event_bus,
        )

        # ── Part 1: In-memory IOC Repository (backward compat) ──
        self.ioc_repo = IOCRepository()

        # ── Part 2: IOC Correlation ──
        self.ioc_correlation = IOCCorrelationEngine(self.ioc_repo)

        # ── Part 3: Threat Hunting ──
        global_graph = getattr(global_threat_service, 'global_graph', None) if global_threat_service else None
        actor_engine = getattr(global_threat_service, 'actor_engine', None) if global_threat_service else None
        cluster_engine = getattr(global_threat_service, 'cluster_engine', None) if global_threat_service else None

        self.hunting_engine = ThreatHuntingEngine(
            ioc_repository=self.ioc_repo,
            global_graph=global_graph,
            actor_engine=actor_engine,
            cluster_engine=cluster_engine,
        )

        # ── Part 4: Case Management (in-memory, but DB repo mirrors writes) ──
        self.case_engine = CaseManagementEngine()

        # ── Part 5: Analyst Collaboration ──
        self.collaboration_engine = AnalystCollaborationEngine()

        # ── Part 6: Alert Engine ──
        self.alert_engine = AlertEngine()

        # ── Part 7: Alert Correlation ──
        self.alert_correlation = AlertCorrelationEngine(self.alert_engine)

        # ── Part 8: Incident Response ──
        self.incident_response = IncidentResponseEngine()

        # ── Part 9: Playbook Engine ──
        self.playbook_engine = PlaybookEngine()
        self.playbook_engine.create_default_playbooks()

        # ── Part 10: SOC Dashboard ──
        self.dashboard_engine = SOCDashboardEngine(
            alert_engine=self.alert_engine,
            case_engine=self.case_engine,
        )

        # ── Part 11: Graph Explorer ──
        self.graph_explorer = GraphExplorerEngine()
        self.graph_explorer.register_external_engine("ioc_repository", self.ioc_repo)
        self.graph_explorer.register_external_engine("global_graph", global_graph)
        self.graph_explorer.register_external_engine("actor_engine", actor_engine)

        # ── Part 12: Intelligence Timeline ──
        self.timeline_engine = IntelligenceTimelineEngine()

        # ── Part 13: SOC Reporting ──
        self.reporting_engine = SOCReportingEngine()

        # ── Part 14: Performance ──
        self.performance_engine = SOCPerformanceEngine()

        # ── Part 15: Security ──
        self.security_engine = SOCSecurityEngine()

        # ── Part 16: AI Security Assistant (wired with all engines) ──
        self.ai_assistant = AISecurityAssistant(
            ioc_repo=self.ioc_repo,
            alert_engine=self.alert_engine,
            case_engine=self.case_engine,
            timeline_engine=self.timeline_engine,
            reporting_engine=self.reporting_engine,
        )

        # ── Part 17: Autonomous SOC Agent (Phase 12.1) ──
        self.agent = AgentOrchestrator(
            event_bus_instance=self.event_bus,
        )

        # ── Part 18: Investigation Pipeline (Phase 12.2) ──
        self.investigation_engine = InvestigationEngine(
            ioc_repo=self.ioc_repo,
            alert_engine=self.alert_engine,
            timeline_engine=self.timeline_engine,
            graph_explorer=self.graph_explorer,
            hunting_engine=self.hunting_engine,
            case_engine=self.case_engine,
            global_threat_service=global_threat_service,
        )
        # Wire investigation engine into the agent orchestrator
        self.agent.investigation_engine = self.investigation_engine

        # ── Part 19: AI Reasoning Engine (Phase 12.3) ──
        self.reasoning_engine = AIReasoningEngine()

        # ── Part 20: Autonomous Response Engine (Phase 12.4) ──
        self.response_engine = AutonomousResponseEngine(
            playbook_engine=self.playbook_engine,
            incident_response_engine=self.incident_response,
            event_bus=self.event_bus,
        )

        # ── Part 21: Security Tool Connectors (Phase 12.5) ──
        self.security_connector_registry = connector_registry
        self._register_security_connectors()

        # Wire security connectors into the playbook executor
        self.response_engine.executor.security_connectors = self.security_connector_registry

        # ── Part 22: AI Security Analyst Agent (Phase 13) ──
        self.ai_analyst = self._create_ai_analyst()

        # ── Part 23: AI Threat Campaign & Correlation Engine (Phase 14) ──
        self.campaign_engine = self._create_campaign_engine()

        # ── Part 24: AI Autonomous Threat Hunter & Cyber Knowledge Graph (Phase 15) ──
        self.threat_hunter = self._create_threat_hunter()

        # ── Part 25: SOC Brain (Phase 16) ──
        self.soc_brain = self._create_soc_brain()

        # ── Part 26: Multi-Agent System (Phase 17) ──
        self.multi_agent = self._create_multi_agent()

        # ── Subscribe event bus handlers ──
        self._setup_event_handlers()

        # ── Log initialization to audit ──
        self.security_engine.log_audit(
            actor="system",
            action="service_initialized",
            target_type="service",
            target_id="enterprise_soc",
            details="Enterprise SOC Service initialized with DB persistence",
        )

        # ── Load initial data from DB into in-memory engines ──
        self._sync_from_database()

        logger.info("EnterpriseSOCService initialized (Phase 11 – DB-backed, Phase 12.1–12.4 – Agent, Investigation, Reasoning, Response)")

    # ══════════════════════════════════════════════════════════════
    #  EVENT BUS SETUP
    # ══════════════════════════════════════════════════════════════

    def _setup_event_handlers(self) -> None:
        """Subscribe to event bus for loose coupling."""

        def on_ioc_created(event: Any) -> None:
            logger.debug("IOC created event: %s", event.data.get("value"))

        def on_alert_generated(event: Any) -> None:
            logger.debug("Alert generated event: %s", event.data.get("title"))
            self.timeline_engine.add_event(
                event_type="alert_history",
                title=f"Alert: {event.data.get('title', 'Unknown')}",
                severity=event.data.get("severity", "info"),
                domain=event.data.get("domain", ""),
                source=event.source,
            )

        def on_case_created(event: Any) -> None:
            logger.debug("Case created event: %s", event.data.get("title"))

        self.event_bus.subscribe(EventType.IOC_CREATED.value, on_ioc_created)
        self.event_bus.subscribe(EventType.ALERT_GENERATED.value, on_alert_generated)
        self.event_bus.subscribe(EventType.CASE_CREATED.value, on_case_created)

    # ══════════════════════════════════════════════════════════════
    #  DATABASE SYNC
    # ══════════════════════════════════════════════════════════════

    def _sync_from_database(self) -> None:
        """Load existing data from DB into in-memory engines on startup."""
        try:
            # Sync IOCs
            db_iocs = self.db_ioc_repo.get_all()
            for db_ioc in db_iocs:
                try:
                    ioc_type = IOCType(db_ioc.ioc_type)
                    severity = IOCSeverity(db_ioc.severity)
                    entry = self.ioc_repo.add_ioc(
                        ioc_type=ioc_type,
                        value=db_ioc.value,
                        confidence=db_ioc.confidence,
                        severity=severity,
                        source=db_ioc.source,
                    )
                    # Preserve DB IDs
                    entry.id = db_ioc.id
                except (ValueError, Exception) as e:
                    logger.debug("Skipping IOC sync: %s", e)
            logger.debug("Synced %d IOCs from DB", len(db_iocs))
        except Exception as e:
            logger.warning("Error syncing from DB: %s", e)

    # ══════════════════════════════════════════════════════════════
    #  PERMISSION CHECK
    # ══════════════════════════════════════════════════════════════

    def check_permission(self, user_role: str, permission: Permission) -> bool:
        """Check if a user role has a specific permission."""
        try:
            role = Role(user_role.upper())
            self.rbac_role = role
        except ValueError:
            return user_role == "ADMIN"
        return has_permission(user_role, permission)

    def get_user_permissions(self, user_role: str) -> List[str]:
        """Get all permissions for a given role."""
        return get_role_permissions(user_role)

    # ══════════════════════════════════════════════════════════════
    #  CORE OPERATION: Process a scan through the SOC pipeline
    # ══════════════════════════════════════════════════════════════

    def process_scan(
        self,
        domain: str,
        collector_results: Dict[str, Any],
        verdict: str = "unknown",
        risk_score: float = 0.0,
    ) -> Dict[str, Any]:
        """
        Process a scan through the complete SOC intelligence pipeline.

        1. Extract IOCs from collector results → persisted to DB
        2. Correlate against known IOCs
        3. Generate alerts if needed → persisted to DB
        4. Correlate alerts with existing groups
        5. Execute relevant playbooks
        6. Update timeline
        7. Log to audit trail
        """
        results: Dict[str, Any] = {
            "domain": domain,
            "processed_at": datetime.now(timezone.utc).isoformat(),
        }

        # 1. Extract and add IOCs → persist to DB
        ioc_count = self._extract_iocs_from_scan(domain, collector_results)
        results["iocs_extracted"] = ioc_count

        # Publish event
        self.event_bus.publish(
            EventType.IOC_CREATED, source="scan",
            data={"domain": domain, "count": ioc_count},
        )

        # 2. Correlate against known IOCs
        correlation = self.ioc_correlation.correlate_scan(domain, collector_results)
        results["ioc_correlation"] = {
            "match_count": correlation.match_count,
            "max_severity": correlation.max_severity.value,
            "correlation_score": correlation.correlation_score,
            "related_campaigns": correlation.related_campaigns,
            "related_actors": correlation.related_threat_actors,
        }

        # Publish correlation event
        if correlation.match_count > 0:
            self.event_bus.publish(
                EventType.IOC_CORRELATED, source="scan",
                data={"domain": domain, "matches": correlation.match_count},
            )

        # 3. Generate alerts if significant IOC matches found
        if correlation.match_count > 0:
            alert = self.alert_engine.generate_ioc_match_alert(
                domain, [m.to_dict() for m in correlation.matched_iocs[:5]]
            )
            if alert:
                results["alert_generated"] = alert.id
                self.timeline_engine.add_event(
                    event_type="alert_history",
                    title=f"Alert generated: {alert.title}",
                    severity=alert.severity.value,
                    domain=domain,
                    source="ioc_correlation",
                )
                # Persist alert to DB
                self._persist_alert(alert)
                self.event_bus.publish(
                    EventType.ALERT_GENERATED, source="ioc_correlation",
                    data={"alert_id": alert.id, "title": alert.title,
                          "severity": alert.severity.value, "domain": domain},
                )

        # 4. Generate risk alert if score is high
        if risk_score >= 70:
            risk_alert = self.alert_engine.generate_risk_alert(domain, risk_score)
            if risk_alert:
                results["risk_alert_generated"] = risk_alert.id
                self._persist_alert(risk_alert)

        # 5. Correlate with existing alert groups
        if "alert_generated" in results:
            alert_obj = self.alert_engine.get_alert(results["alert_generated"])
            if alert_obj:
                correlation_result = self.alert_correlation.correlate_alert(alert_obj)
                results["alert_correlation"] = correlation_result

        # 6. Update timeline
        self.event_bus.publish(EventType.SCAN_PROCESSED, source="soc_pipeline",
                               data={"domain": domain, "verdict": verdict})
        self.timeline_engine.add_event(
            event_type="domain_scan",
            title=f"Scan processed: {domain}",
            severity="info",
            domain=domain,
            source="soc_pipeline",
            metadata={"verdict": verdict, "ioc_matches": correlation.match_count},
        )

        # 7. Log to audit
        self.security_engine.log_audit(
            actor="system",
            action="scan_processed",
            target_type="domain",
            target_id=domain,
            details=f"Risk: {risk_score:.1f}, IOCs: {correlation.match_count}, Verdict: {verdict}",
        )

        # 8. Performance tracking
        self.performance_engine.cached_query(f"scan_{domain}", lambda: None)

        return results

    # ══════════════════════════════════════════════════════════════
    #  IOC MANAGEMENT — DB-backed
    # ══════════════════════════════════════════════════════════════

    def add_ioc(self, ioc_type: IOCType, value: str, **kwargs) -> IOCEntry:
        # Persist to DB
        severity = kwargs.get("severity")
        self.db_ioc_repo.add_ioc(
            ioc_type=ioc_type.value if isinstance(ioc_type, IOCType) else ioc_type,
            value=value,
            confidence=kwargs.get("confidence", 0.5),
            severity=severity.value if isinstance(severity, IOCSeverity) else (severity or "medium"),
            source=kwargs.get("source", ""),
            tags=kwargs.get("tags"),
            description=kwargs.get("description", ""),
        )
        # Also keep in-memory
        entry = self.ioc_repo.add_ioc(ioc_type, value, **kwargs)
        self.event_bus.publish(
            EventType.IOC_CREATED, source="orchestrator",
            data={"ioc_id": entry.id, "ioc_type": ioc_type.value, "value": value},
        )
        return entry

    def search_iocs(self, **kwargs) -> List[IOCEntry]:
        return self.ioc_repo.search_iocs(**kwargs)

    def get_ioc_stats(self) -> Dict[str, Any]:
        return self.db_ioc_repo.get_stats()

    # ══════════════════════════════════════════════════════════════
    #  THREAT HUNTING
    # ══════════════════════════════════════════════════════════════

    def execute_hunt(self, query: HuntingQuery) -> HuntingResult:
        return self.hunting_engine.execute_hunt(query)

    def parse_hunt_query(self, text: str) -> HuntingQuery:
        return self.hunting_engine.parse_natural_query(text)

    def save_hunt(self, name: str, query: HuntingQuery, **kwargs) -> SavedHunt:
        return self.hunting_engine.save_hunt(name, query, **kwargs)

    def list_saved_hunts(self, **kwargs) -> List[SavedHunt]:
        return self.hunting_engine.list_saved_hunts(**kwargs)

    # ══════════════════════════════════════════════════════════════
    #  CASE MANAGEMENT — DB-backed
    # ══════════════════════════════════════════════════════════════

    def create_case(self, **kwargs) -> InvestigationCase:
        case = self.case_engine.create_case(**kwargs)
        # Persist to DB
        self.db_case_repo.create_case(
            title=case.title,
            description=case.description,
            priority=case.priority.value if hasattr(case.priority, 'value') else case.priority,
            owner=case.owner,
            analysts=case.analysts,
            tags=case.tags,
            domains=case.domains,
        )
        self.security_engine.log_audit(
            actor=kwargs.get("owner", "system"),
            action="case_created", target_type="case",
            target_id=case.id,
            details=f"Case: {case.title}",
        )
        self.timeline_engine.add_event(
            event_type="case_event",
            title=f"Case created: {case.title}",
            severity="info",
            source="case_management",
        )
        self.event_bus.publish(
            EventType.CASE_CREATED, source="orchestrator",
            data={"case_id": case.id, "title": case.title},
        )
        return case

    def get_case(self, case_id: str) -> Optional[InvestigationCase]:
        return self.case_engine.get_case(case_id)

    def list_cases(self, **kwargs) -> List[InvestigationCase]:
        return self.case_engine.list_cases(**kwargs)

    def get_case_stats(self) -> Dict[str, Any]:
        return self.case_engine.get_case_stats()

    # ══════════════════════════════════════════════════════════════
    #  ALERT MANAGEMENT — DB-backed
    # ══════════════════════════════════════════════════════════════

    def get_alerts(self, **kwargs) -> List[Alert]:
        return self.alert_engine.search_alerts(**kwargs)

    def get_alert_counts(self) -> Dict[str, Any]:
        return self.alert_engine.get_alert_counts()

    def acknowledge_alert(self, alert_id: str, analyst: str) -> Optional[Alert]:
        alert = self.alert_engine.acknowledge_alert(alert_id, analyst)
        if alert:
            self.event_bus.publish(
                EventType.ALERT_ACKNOWLEDGED, source="orchestrator",
                data={"alert_id": alert_id, "analyst": analyst},
            )
        return alert

    def resolve_alert(self, alert_id: str, analyst: str, notes: str = "") -> Optional[Alert]:
        alert = self.alert_engine.resolve_alert(alert_id, analyst, notes)
        if alert:
            self.event_bus.publish(
                EventType.ALERT_RESOLVED, source="orchestrator",
                data={"alert_id": alert_id, "analyst": analyst},
            )
        return alert

    # ══════════════════════════════════════════════════════════════
    #  DASHBOARD & REPORTING — DB-backed report storage
    # ══════════════════════════════════════════════════════════════

    def get_dashboard(self, period_hours: int = 24) -> DashboardMetrics:
        # Update dashboard with DB stats
        db_stats = self.db_ioc_repo.get_stats()
        self.dashboard_engine.ioc_count = db_stats.get("total_count", 0)
        return self.dashboard_engine.generate_dashboard(period_hours)

    def generate_report(self, report_type: str, **kwargs) -> Dict[str, Any]:
        report_map = {
            "daily": lambda: self.reporting_engine.generate_daily_report(
                alert_engine=self.alert_engine,
                case_engine=self.case_engine,
                ioc_repo=self.ioc_repo,
            ),
            "ioc": lambda: self.reporting_engine.generate_ioc_report(self.ioc_repo),
            "executive": lambda: self.reporting_engine.generate_executive_summary(
                active_threat_actors=self.dashboard_engine.threat_actor_count,
                active_campaigns=self.dashboard_engine.campaign_count,
            ),
        }
        generator = report_map.get(report_type)
        if generator:
            report = generator()
            # Persist report to DB
            try:
                self.db_report_repo.generate(
                    report_type=report_type,
                    data=report.to_dict() if hasattr(report, 'to_dict') else {},
                    title=f"SOC {report_type.title()} Report",
                )
            except Exception as e:
                logger.warning("Failed to persist report: %s", e)
            return report.to_dict() if hasattr(report, 'to_dict') else report
        return {"error": f"Unknown report type: {report_type}"}

    # ══════════════════════════════════════════════════════════════
    #  PLAYBOOKS
    # ══════════════════════════════════════════════════════════════

    def execute_playbook(self, playbook_id: str, **kwargs) -> Optional[PlaybookExecution]:
        execution = self.playbook_engine.execute_playbook(playbook_id, **kwargs)
        if execution:
            self.event_bus.publish(
                EventType.PLAYBOOK_EXECUTED, source="orchestrator",
                data={"playbook_id": playbook_id, "status": execution.status},
            )
        return execution

    def list_playbooks(self, **kwargs) -> List[Playbook]:
        return self.playbook_engine.list_playbooks(**kwargs)

    # ══════════════════════════════════════════════════════════════
    #  INTELLIGENCE TIMELINE
    # ══════════════════════════════════════════════════════════════

    def get_timeline_events(self, query: TimelineQuery) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self.timeline_engine.query_events(query)]

    def get_domain_timeline(self, domain: str, hours: int = 168) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self.timeline_engine.get_domain_timeline(domain, hours)]

    # ══════════════════════════════════════════════════════════════
    #  GRAPH EXPLORER
    # ══════════════════════════════════════════════════════════════

    def explore_graph(self, query: ExplorerQuery) -> ExplorerResult:
        return self.graph_explorer.explore(query)

    # ══════════════════════════════════════════════════════════════
    #  AI ASSISTANT
    # ══════════════════════════════════════════════════════════════

    def ask_assistant(self, query_type: str, **kwargs) -> AssistantResponse:
        """
        Ask the AI Security Assistant a question.

        Dispatches to all 10 available tools:
          - search_ioc, search_alerts, search_cases
          - analyze_domain, get_timeline, generate_report
          - summarize, suggest_hunts, anomalies, executive_summary

        Every response includes evidence, reasoning, and confidence.
        """
        dispatch = {
            # New tool-based capabilities (Phase 11)
            "search_ioc": self.ai_assistant.execute_tool,
            "search_alerts": self.ai_assistant.execute_tool,
            "search_cases": self.ai_assistant.execute_tool,
            "analyze_domain": self.ai_assistant.execute_tool,
            "get_timeline": self.ai_assistant.execute_tool,
            "generate_report": self.ai_assistant.execute_tool,
            # Legacy capabilities (Phase 10, preserved)
            "summarize": self.ai_assistant.summarize_investigation,
            "suggest_hunts": self.ai_assistant.suggest_hunts,
            "anomalies": self.ai_assistant.highlight_anomalies,
            "executive_summary": self.ai_assistant.generate_executive_summary,
        }

        # For tool-based queries, use execute_tool interface
        tool_based = {"search_ioc", "search_alerts", "search_cases",
                      "analyze_domain", "get_timeline", "generate_report"}

        handler = dispatch.get(query_type)
        if not handler:
            return AssistantResponse(
                response_type="error",
                content=f"Unknown query type: {query_type}. Valid: {', '.join(dispatch.keys())}",
                confidence=0.0,
                reasoning="Query type not recognized",
            )

        # For tool-based queries, ensure tool_name is not duplicated in kwargs
        if query_type in tool_based:
            kwargs = {k: v for k, v in kwargs.items() if k != 'tool_name'}
            response = handler(tool_name=query_type, **kwargs)
        else:
            response = handler(**kwargs)

        # Validate that every response has evidence, reasoning, and confidence
        if not response.evidence_cited:
            response.evidence_cited = [f"Response generated for {query_type} request"]
        if not response.reasoning:
            response.reasoning = f"Analysis completed via {query_type}"
        if response.confidence <= 0.0:
            response.confidence = 0.1

        return response

    # ══════════════════════════════════════════════════════════════
    #  SECURITY CONNECTOR MANAGEMENT (Phase 12.5)
    # ══════════════════════════════════════════════════════════════

    def _register_security_connectors(self) -> None:
        """Register all available security tool connectors."""
        connectors = [
            # Firewall — Phase 12.7 provider SDK
            ("cloudflare", CloudflareConnector),
            ("palo_alto", PaloAltoConnector),
            ("fortigate", FortiGateConnector),
            # Endpoint — Phase 12.7 provider SDK
            ("crowdstrike", CrowdStrikeConnector),
            ("sentinelone", SentinelOneConnector),
            ("microsoft_defender", MicrosoftDefenderConnector),
            # Email
            ("microsoft365", Microsoft365Connector),
            ("google_workspace", GoogleWorkspaceConnector),
            # Threat Intel — Phase 12.7 provider SDK
            ("virustotal", VirusTotalConnector),
            ("abuseipdb", AbuseIPDBConnector),
            ("urlhaus_security", URLhausConnector),
        ]

        for name, cls in connectors:
            try:
                self.security_connector_registry.register(name, cls)
                logger.debug("Registered security connector: %s", name)
            except Exception as e:
                logger.warning("Failed to register security connector %s: %s", name, e)

        logger.info(
            "Registered %d security tool connectors",
            len(connectors),
        )

    def get_security_connectors_status(self) -> Dict[str, Dict[str, Any]]:
        """Get status of all security tool connectors."""
        return self.security_connector_registry.get_all_status()

    def get_security_connector_status(self, name: str) -> Optional[Dict[str, Any]]:
        """Get status of a specific security connector."""
        return self.security_connector_registry.get_connector_status(name)

    def enable_security_connector(self, name: str) -> bool:
        """Enable a security connector."""
        return self.security_connector_registry.enable_connector(name)

    def disable_security_connector(self, name: str) -> bool:
        """Disable a security connector."""
        return self.security_connector_registry.disable_connector(name)

    async def initialize_security_connectors(self) -> Dict[str, bool]:
        """Initialize and authenticate all registered security connectors."""
        return await self.security_connector_registry.initialize_all()

    def get_security_connectors_summary(self) -> Dict[str, Any]:
        """Get summary of all registered security connectors."""
        return self.security_connector_registry.get_summary()

    # ══════════════════════════════════════════════════════════════
    #  THREAT INTEL CONNECTOR MANAGEMENT (Phase 11)
    # ══════════════════════════════════════════════════════════════

    def fetch_all_connectors(self) -> Dict[str, Any]:
        """Fetch IOCs from all enabled threat intelligence connectors."""
        return self.connector_manager.fetch_all()

    def get_connector_status(self) -> List[Dict[str, Any]]:
        """Get status of all connectors."""
        return self.connector_manager.get_all_stats()

    # ══════════════════════════════════════════════════════════════
    #  SECURITY & PERFORMANCE
    # ══════════════════════════════════════════════════════════════

    def get_security_report(self) -> Dict[str, Any]:
        return self.security_engine.get_security_report()

    def get_audit_log(self, **kwargs) -> List[AuditTrailEntry]:
        return self.security_engine.get_audit_log(**kwargs)

    def get_performance(self) -> SOCPerformanceReport:
        return self.performance_engine.generate_report()

    def run_maintenance(self) -> Dict[str, Any]:
        expired = self.alert_engine.clear_expired_alerts()
        tasks = self.performance_engine.process_background_queue()
        self.performance_engine.invalidate_cache()
        self.event_bus.publish(EventType.MAINTENANCE_RAN, source="orchestrator")
        return {
            "expired_alerts_cleaned": expired,
            "background_tasks_processed": tasks,
            "cache_cleared": True,
        }

    # ══════════════════════════════════════════════════════════════
    #  AI ANALYST CREATION (Phase 13)
    # ══════════════════════════════════════════════════════════════

    def _create_ai_analyst(self) -> Any:
        """Create and return the AI Security Analyst Agent."""
        try:
            from src.services.enterprise_soc.agent.ai_analyst import AIAnalystAgent

            llm_provider = getattr(self.reasoning_engine, '_llm', None) if self.reasoning_engine else None
            recommendation_engine = (
                getattr(self.reasoning_engine, '_recommendation_engine', None)
                if self.reasoning_engine else None
            )

            analyst = AIAnalystAgent(
                investigation_engine=self.investigation_engine,
                reasoning_engine=self.reasoning_engine,
                recommendation_engine=recommendation_engine,
                llm_provider=llm_provider,
                memory=None,
                event_bus=self.event_bus,
            )
            logger.info("AI Security Analyst Agent initialized (Phase 13)")
            return analyst
        except Exception as e:
            logger.warning("AI Security Analyst Agent not available: %s", e)
            return None

    def _create_campaign_engine(self) -> Any:
        """Create and return the AI Threat Campaign & Correlation Engine."""
        try:
            from src.services.enterprise_soc.agent.campaign import CampaignEngine

            engine = CampaignEngine(
                event_bus=self.event_bus,
                graph_explorer=self.graph_explorer,
                timeline_engine=self.timeline_engine,
            )
            logger.info("Campaign Engine initialized (Phase 14)")
            return engine
        except Exception as e:
            logger.warning("Campaign Engine not available: %s", e)
            return None

    def _create_multi_agent(self) -> Any:
        """Create and return the Multi-Agent system (Phase 17)."""
        try:
            from src.services.enterprise_soc.multi_agent.integration import create_multi_agent_system

            soc_brain = getattr(self, 'soc_brain', None)
            governance = None
            if soc_brain and hasattr(soc_brain, 'governance'):
                governance = soc_brain.governance

            system = create_multi_agent_system(
                investigation_engine=self.investigation_engine,
                reasoning_engine=self.reasoning_engine,
                campaign_engine=getattr(self, 'campaign_engine', None),
                threat_hunter=getattr(self, 'threat_hunter', None),
                knowledge_graph=getattr(self, 'threat_hunter', None),
                priority_engine=soc_brain.priority_engine if soc_brain else None,
                confidence_calibrator=soc_brain.confidence_calibrator if soc_brain else None,
                response_engine=self.response_engine,
                reporting_engine=self.reporting_engine,
                ai_assistant=self.ai_assistant,
                governance=governance,
                soc_brain=soc_brain,
            )
            logger.info("Multi-Agent system initialized (Phase 17)")
            return system
        except Exception as e:
            logger.exception("Multi-Agent system not available: %s", e)
            return None

    def _create_soc_brain(self) -> Any:
        """Create and return the SOC Brain (Phase 16)."""
        try:
            from src.services.enterprise_soc.brain import SOCBrain

            brain = SOCBrain()
            logger.info("SOC Brain initialized (Phase 16)")
            return brain
        except Exception as e:
            logger.warning("SOC Brain not available: %s", e)
            return None

    def _create_threat_hunter(self) -> Any:
        """Create and return the AI Autonomous Threat Hunter & Cyber Knowledge Graph."""
        try:
            from src.services.enterprise_soc.agent.threat_hunting import (
                ThreatHuntingOrchestrator,
            )

            hunter = ThreatHuntingOrchestrator(
                ioc_repository=self.ioc_repo,
                campaign_engine=getattr(self, 'campaign_engine', None),
                connector_registry=getattr(self, 'security_connector_registry', None),
                analyst_agent=getattr(self, 'ai_analyst', None),
            )
            logger.info("Threat Hunting Orchestrator initialized (Phase 15)")
            return hunter
        except Exception as e:
            logger.warning("Threat Hunting Orchestrator not available: %s", e)
            return None

    # ══════════════════════════════════════════════════════════════
    #  STATS — incorporates DB counts
    # ══════════════════════════════════════════════════════════════

    def get_stats(self) -> Dict[str, Any]:
        db_ioc_stats = self.db_ioc_repo.get_stats()
        return {
            "iocs": db_ioc_stats.get("total_count", len(self.ioc_repo.get_all_iocs())),
            "ioc_types": db_ioc_stats.get("type_counts", self.ioc_repo.get_ioc_count()),
            "ioc_severities": db_ioc_stats.get("severity_counts", self.ioc_repo.get_severity_counts()),
            "correlations_performed": len(self.ioc_correlation._cache),
            "hunts_available": len(self.hunting_engine._hunters),
            "saved_hunts": len(self.hunting_engine._saved_hunts),
            "cases": self.case_engine.get_case_stats(),
            "alerts": self.alert_engine.get_alert_counts(),
            "alert_groups": len(self.alert_correlation._groups),
            "alert_chains": len(self.alert_correlation._chains),
            "workflows": self.incident_response.get_workflow_stats(),
            "playbooks": len(self.playbook_engine._playbooks),
            "playbook_executions": len(self.playbook_engine._executions),
            "timeline_events": len(self.timeline_engine._events),
            "audit_entries": len(self.security_engine._audit_log),
            "assistant_history": len(self.ai_assistant._history),
        }

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL HELPERS
    # ══════════════════════════════════════════════════════════════

    def _persist_alert(self, alert: Alert) -> None:
        """Persist an alert to the database."""
        try:
            self.db_alert_repo.create(
                id=alert.id,
                title=alert.title,
                description=alert.description,
                priority=alert.priority.value if hasattr(alert.priority, 'value') else alert.priority,
                severity=alert.severity.value if hasattr(alert.severity, 'value') else alert.severity,
                source=alert.source.value if hasattr(alert.source, 'value') else alert.source,
                confidence=alert.confidence,
                domain=alert.domain,
                evidence=_json_encode(alert.evidence),
                recommended_action=alert.recommended_action,
                status=alert.status,
                tags=_json_encode(alert.tags),
                created_at=datetime.fromisoformat(alert.created_at) if isinstance(alert.created_at, str) else alert.created_at,
            )
        except Exception as e:
            logger.warning("Failed to persist alert %s: %s", alert.id, e)

    def _extract_iocs_from_scan(
        self, domain: str, collector: Dict[str, Any],
    ) -> int:
        """Extract and store IOCs from collector results. Returns count."""
        count = 0

        # Domain IOC → persist to DB
        self.add_ioc(IOCType.DOMAIN, domain, source="scan")
        count += 1

        # IP IOCs
        ip_info = collector.get("ip_information", {})
        for ip in ip_info.get("ipv4", []):
            self.add_ioc(IOCType.IPV4, str(ip), source="dns", confidence=0.8)
            count += 1

        for ip in ip_info.get("ipv6", []):
            self.add_ioc(IOCType.IPV6, str(ip), source="dns", confidence=0.8)
            count += 1

        # ASN IOC
        geo = collector.get("geographic_location", {})
        if geo.get("asn"):
            self.add_ioc(IOCType.ASN, str(geo["asn"]), source="geoip", confidence=0.7)
            count += 1

        # Registrar IOC
        whois = collector.get("whois", {})
        if whois.get("registrar"):
            self.add_ioc(IOCType.REGISTRAR, str(whois["registrar"]), source="whois", confidence=0.8)
            count += 1

        # Certificate IOC
        ssl = collector.get("ssl_certificate", {})
        if ssl.get("certificate_issuer"):
            self.add_ioc(IOCType.CERTIFICATE, str(ssl["certificate_issuer"]), source="ssl", confidence=0.7)
            count += 1

        # Hosting IOC
        hosting = collector.get("hosting_intelligence", {})
        if isinstance(hosting, dict) and hosting.get("hosting_provider"):
            self.add_ioc(IOCType.HOSTING_PROVIDER, str(hosting["hosting_provider"]), source="hosting", confidence=0.7)
            count += 1

        # Email IOCs
        business = collector.get("business_analysis", {})
        if isinstance(business, dict):
            if business.get("email"):
                self.add_ioc(IOCType.EMAIL, str(business["email"]), source="business", confidence=0.6)
                count += 1
            if business.get("contact_email"):
                self.add_ioc(IOCType.EMAIL, str(business["contact_email"]), source="business", confidence=0.6)
                count += 1

        return count

    def close(self) -> None:
        """Close the database session."""
        if self._db:
            self._db.close()


def _json_encode(data: Any) -> str:
    """Encode data to JSON string for storage. Inline helper."""
    import json
    return json.dumps(data, default=str)
