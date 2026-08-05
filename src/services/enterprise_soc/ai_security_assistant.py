"""
PhishGuard AI – AI Security Assistant
=======================================
Phase 11: Tool-based AI assistant for SOC analysts.

Tools:
  - search_ioc(): Search indicators of compromise
  - search_alerts(): Search security alerts
  - search_cases(): Search investigation cases
  - analyze_domain(): Analyze a domain's threat profile
  - get_timeline(): Get intelligence timeline events
  - generate_report(): Generate SOC reports

Requirements:
  - Never fabricates facts. Always cites supporting evidence.
  - Every recommendation includes reasoning.
  - Every answer references evidence.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Callable
from collections import defaultdict

from src.services.enterprise_soc.ioc_repository import IOCRepository, IOCType, IOCSeverity

logger = logging.getLogger(__name__)


@dataclass
class InvestigationSummary:
    """Summary of an investigation."""
    domain: str = ""
    title: str = ""
    summary: str = ""
    key_findings: List[str] = field(default_factory=list)
    risk_assessment: str = ""
    confidence: float = 0.0
    evidence_cited: List[str] = field(default_factory=list)
    iocs_found: int = 0
    related_campaigns: List[str] = field(default_factory=list)
    related_actors: List[str] = field(default_factory=list)
    recommended_action: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "title": self.title,
            "summary": self.summary,
            "key_findings": self.key_findings,
            "risk_assessment": self.risk_assessment,
            "confidence": round(self.confidence, 2),
            "evidence_cited": self.evidence_cited,
            "iocs_found": self.iocs_found,
            "related_campaigns": self.related_campaigns,
            "related_actors": self.related_actors,
            "recommended_action": self.recommended_action,
        }


@dataclass
class AttackPathAnalysis:
    """Analysis of likely attack paths."""
    domain: str = ""
    attack_paths: List[Dict[str, Any]] = field(default_factory=list)
    entry_points: List[str] = field(default_factory=list)
    likely_objectives: List[str] = field(default_factory=list)
    techniques_observed: List[str] = field(default_factory=list)
    kill_chain_stage: str = ""
    confidence: float = 0.0
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "attack_paths": self.attack_paths,
            "entry_points": self.entry_points,
            "likely_objectives": self.likely_objectives,
            "techniques_observed": self.techniques_observed,
            "kill_chain_stage": self.kill_chain_stage,
            "confidence": round(self.confidence, 2),
            "evidence": self.evidence,
        }


@dataclass
class AnomalyReport:
    """Report of detected anomalies."""
    domain: str = ""
    anomalies: List[Dict[str, Any]] = field(default_factory=list)
    anomaly_count: int = 0
    overall_anomaly_score: float = 0.0
    critical_anomalies: int = 0
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "anomalies": self.anomalies[:20],
            "anomaly_count": self.anomaly_count,
            "overall_anomaly_score": round(self.overall_anomaly_score, 2),
            "critical_anomalies": self.critical_anomalies,
            "summary": self.summary,
        }


@dataclass
class AssistantResponse:
    """A response from the AI Security Assistant."""
    response_type: str = ""
    content: str = ""
    structured_data: Optional[Dict[str, Any]] = None
    confidence: float = 0.0
    evidence_cited: List[str] = field(default_factory=list)
    tool_used: str = ""
    reasoning: str = ""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "response_type": self.response_type,
            "content": self.content,
            "structured_data": self.structured_data,
            "confidence": round(self.confidence, 2),
            "evidence_cited": self.evidence_cited,
            "tool_used": self.tool_used,
            "reasoning": self.reasoning,
            "generated_at": self.generated_at,
        }


class AISecurityAssistant:
    """
    AI Security Assistant — tool-based architecture.

    All tools query real data and return evidence-backed answers.
    Never fabricates facts. Always cites supporting evidence.
    Every recommendation includes reasoning.
    """

    def __init__(
        self,
        ioc_repo: Optional[IOCRepository] = None,
        alert_engine: Optional[Any] = None,
        case_engine: Optional[Any] = None,
        timeline_engine: Optional[Any] = None,
        reporting_engine: Optional[Any] = None,
    ) -> None:
        self.ioc_repo = ioc_repo
        self.alert_engine = alert_engine
        self.case_engine = case_engine
        self.timeline_engine = timeline_engine
        self.reporting_engine = reporting_engine
        self._history: List[AssistantResponse] = []

        # Register available tools
        self._tools: Dict[str, Dict[str, Any]] = {
            "search_ioc": {
                "description": "Search for indicators of compromise by type, value, severity, or confidence",
                "handler": self.search_ioc,
                "params": ["query", "ioc_type", "severity", "min_confidence"],
            },
            "search_alerts": {
                "description": "Search security alerts by status, priority, source, or domain",
                "handler": self.search_alerts,
                "params": ["status", "priority", "domain", "source"],
            },
            "search_cases": {
                "description": "Search investigation cases by status, priority, owner, or domain",
                "handler": self.search_cases,
                "params": ["status", "priority", "owner", "domain"],
            },
            "analyze_domain": {
                "description": "Analyze a domain's complete threat profile including IOCs, alerts, and cases",
                "handler": self.analyze_domain,
                "params": ["domain"],
            },
            "get_timeline": {
                "description": "Get intelligence timeline events for a domain or time period",
                "handler": self.get_timeline,
                "params": ["domain", "hours_back", "event_type"],
            },
            "generate_report": {
                "description": "Generate a SOC report (daily, ioc, or executive summary)",
                "handler": self.generate_report,
                "params": ["report_type"],
            },
        }

    # ══════════════════════════════════════════════════════════════════
    #  TOOL EXECUTION
    # ══════════════════════════════════════════════════════════════════

    def execute_tool(self, tool_name: str, **kwargs) -> AssistantResponse:
        """Execute a named tool with the given parameters."""
        tool = self._tools.get(tool_name)
        if not tool:
            return AssistantResponse(
                response_type="error",
                content=f"Unknown tool: {tool_name}. Available: {', '.join(self._tools.keys())}",
                confidence=0.0,
                tool_used=tool_name,
                reasoning="Tool not found in registry",
            )
        try:
            handler = tool["handler"]
            response = handler(**kwargs)
            response.tool_used = tool_name
            self._history.append(response)
            return response
        except Exception as e:
            return AssistantResponse(
                response_type="error",
                content=f"Error executing {tool_name}: {str(e)}",
                confidence=0.0,
                tool_used=tool_name,
                reasoning="Exception during tool execution",
            )

    def get_available_tools(self) -> Dict[str, Dict[str, Any]]:
        """Get the list of available tools with descriptions and params."""
        return {
            name: {"description": info["description"], "params": info["params"]}
            for name, info in self._tools.items()
        }

    # ══════════════════════════════════════════════════════════════════
    #  TOOL: search_ioc()
    # ══════════════════════════════════════════════════════════════════

    def search_ioc(
        self,
        query: str = "",
        ioc_type: Optional[str] = None,
        severity: Optional[str] = None,
        min_confidence: float = 0.0,
        max_results: int = 20,
    ) -> AssistantResponse:
        """Search indicators of compromise with evidence-backed results."""
        evidence: List[str] = []
        results = []

        if self.ioc_repo:
            try:
                type_enum = IOCType(ioc_type) if ioc_type else None
                sev_enum = IOCSeverity(severity) if severity else None

                found = self.ioc_repo.search_iocs(
                    query=query,
                    ioc_type=type_enum,
                    severity=sev_enum,
                    min_confidence=min_confidence,
                    page_size=max_results,
                )
                results = [i.to_dict() for i in found]
                evidence.append(f"Found {len(results)} IOCs matching criteria")
                if results:
                    severities = defaultdict(int)
                    types = defaultdict(int)
                    for r in results:
                        severities[r.get("severity", "unknown")] += 1
                        types[r.get("ioc_type", "unknown")] += 1
                    evidence.append(f"Severity distribution: {dict(severities)}")
                    evidence.append(f"Type distribution: {dict(types)}")
            except Exception as e:
                evidence.append(f"Search error: {str(e)}")
        else:
            evidence.append("IOC repository not available")

        content = f"IOC search returned {len(results)} results."
        if results:
            content += f" Top types: {', '.join(list(dict.fromkeys(r.get('ioc_type', '') for r in results))[:5])}."

        return AssistantResponse(
            response_type="ioc_search",
            content=content,
            structured_data={"iocs": results[:max_results], "total": len(results)},
            confidence=min(0.5 + len(results) * 0.02, 0.95) if self.ioc_repo else 0.0,
            evidence_cited=evidence,
            reasoning=f"Searched IOCs with query='{query}', type={ioc_type}, severity={severity}",
        )

    # ══════════════════════════════════════════════════════════════════
    #  TOOL: search_alerts()
    # ══════════════════════════════════════════════════════════════════

    def search_alerts(
        self,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        domain: Optional[str] = None,
        source: Optional[str] = None,
        max_results: int = 20,
    ) -> AssistantResponse:
        """Search security alerts with evidence-backed results."""
        evidence: List[str] = []
        results = []

        if self.alert_engine:
            try:
                from src.services.enterprise_soc.alert_engine import AlertPriority, AlertSource

                priority_enum = AlertPriority(priority) if priority else None
                source_enum = AlertSource(source) if source else None

                found = self.alert_engine.search_alerts(
                    status=status,
                    priority=priority_enum,
                    source=source_enum,
                    domain=domain,
                    page_size=max_results,
                )
                results = [a.to_dict() for a in found]
                evidence.append(f"Found {len(results)} alerts matching criteria")
                if results:
                    statuses = defaultdict(int)
                    for r in results:
                        statuses[r.get("status", "unknown")] += 1
                    evidence.append(f"Status distribution: {dict(statuses)}")
            except Exception as e:
                evidence.append(f"Search error: {str(e)}")
        else:
            evidence.append("Alert engine not available")

        content = f"Alert search returned {len(results)} results."
        if evidence:
            content += f" {evidence[0]}."

        return AssistantResponse(
            response_type="alert_search",
            content=content,
            structured_data={"alerts": results[:max_results], "total": len(results)},
            confidence=min(0.5 + len(results) * 0.03, 0.95) if self.alert_engine else 0.0,
            evidence_cited=evidence,
            reasoning=f"Searched alerts with status={status}, priority={priority}, domain={domain}",
        )

    # ══════════════════════════════════════════════════════════════════
    #  TOOL: search_cases()
    # ══════════════════════════════════════════════════════════════════

    def search_cases(
        self,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        owner: Optional[str] = None,
        domain: Optional[str] = None,
        max_results: int = 20,
    ) -> AssistantResponse:
        """Search investigation cases with evidence-backed results."""
        evidence: List[str] = []
        results = []

        if self.case_engine:
            try:
                from src.services.enterprise_soc.case_management import CaseStatus, CasePriority

                status_enum = CaseStatus(status) if status else None
                priority_enum = CasePriority(priority) if priority else None

                found = self.case_engine.list_cases(
                    status=status_enum,
                    priority=priority_enum,
                    owner=owner,
                    domain=domain,
                    page_size=max_results,
                )
                results = [c.to_dict() for c in found]
                evidence.append(f"Found {len(results)} cases matching criteria")
                if results:
                    by_status = defaultdict(int)
                    for r in results:
                        by_status[r.get("status", "unknown")] += 1
                    evidence.append(f"Status breakdown: {dict(by_status)}")
            except Exception as e:
                evidence.append(f"Search error: {str(e)}")
        else:
            evidence.append("Case engine not available")

        content = f"Case search returned {len(results)} results."
        if evidence:
            content += f" {evidence[0]}."

        return AssistantResponse(
            response_type="case_search",
            content=content,
            structured_data={"cases": results[:max_results], "total": len(results)},
            confidence=min(0.5 + len(results) * 0.03, 0.95) if self.case_engine else 0.0,
            evidence_cited=evidence,
            reasoning=f"Searched cases with status={status}, priority={priority}, owner={owner}",
        )

    # ══════════════════════════════════════════════════════════════════
    #  TOOL: analyze_domain()
    # ══════════════════════════════════════════════════════════════════

    def analyze_domain(self, domain: str) -> AssistantResponse:
        """
        Analyze a domain's complete threat profile.

        Gathers evidence from IOCs, alerts, and cases related to the domain.
        Every claim is backed by cited evidence.
        """
        evidence: List[str] = []
        key_findings: List[str] = []
        alerts_found: List[Dict[str, Any]] = []
        cases_found: List[Dict[str, Any]] = []
        iocs_found: List[Dict[str, Any]] = []
        ioc_count = 0

        # 1. Check IOCs
        if self.ioc_repo:
            try:
                iocs = self.ioc_repo.search_iocs(query=domain, page_size=20)
                iocs_found = [i.to_dict() for i in iocs]
                ioc_count = len(iocs_found)
                if ioc_count > 0:
                    evidence.append(f"Found {ioc_count} IOCs related to {domain}")
                    max_sev = max(
                        (i.get("severity", "low") for i in iocs_found),
                        key=lambda s: {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(s, 0),
                    )
                    key_findings.append(f"Domain {domain} has {ioc_count} associated IOCs (max severity: {max_sev})")
                else:
                    evidence.append(f"No IOCs found for {domain}")
            except Exception as e:
                evidence.append(f"IOC query error: {str(e)}")

        # 2. Check alerts
        if self.alert_engine:
            try:
                alerts = self.alert_engine.get_alerts_for_domain(domain)
                alerts_found = [a.to_dict() for a in alerts]
                if alerts_found:
                    evidence.append(f"Found {len(alerts_found)} alerts for {domain}")
                    open_count = sum(1 for a in alerts if a.status in ("new", "acknowledged"))
                    key_findings.append(f"{open_count} unresolved alerts for {domain}")
                else:
                    evidence.append(f"No alerts found for {domain}")
            except Exception as e:
                evidence.append(f"Alert query error: {str(e)}")

        # 3. Check cases
        if self.case_engine:
            try:
                cases = self.case_engine.list_cases(domain=domain, page_size=20)
                cases_found = [c.to_dict() for c in cases]
                if cases_found:
                    evidence.append(f"Found {len(cases_found)} cases involving {domain}")
                    key_findings.append(f"Domain {domain} appears in {len(cases_found)} investigation cases")
                else:
                    evidence.append(f"No cases found for {domain}")
            except Exception as e:
                evidence.append(f"Case query error: {str(e)}")

        # 4. Build risk assessment
        risk_score = 0.0
        if ioc_count > 0:
            risk_score += min(ioc_count * 0.1, 0.5)
        if alerts_found:
            risk_score += min(len(alerts_found) * 0.05, 0.3)
        if cases_found:
            risk_score += min(len(cases_found) * 0.05, 0.2)

        risk_level = "CRITICAL" if risk_score >= 0.8 else "HIGH" if risk_score >= 0.5 else "MEDIUM" if risk_score >= 0.2 else "LOW"
        recommended = "Block and investigate immediately" if risk_level == "CRITICAL" else \
                      "Monitor closely and investigate" if risk_level == "HIGH" else \
                      "Review periodically" if risk_level == "MEDIUM" else "No action required"

        # 5. Generate reasoning
        reasoning_parts = []
        if ioc_count > 0:
            reasoning_parts.append(f"Domain has {ioc_count} known IOCs indicating threat association")
        if alerts_found:
            reasoning_parts.append(f"Active alerts suggest ongoing security concerns")
        if not iocs_found and not alerts_found and not cases_found:
            reasoning_parts.append(f"No threat intelligence data found for this domain")
        reasoning = "; ".join(reasoning_parts) if reasoning_parts else "Insufficient data for analysis"

        content = (
            f"Domain Analysis for {domain}: {risk_level} Risk. "
            f"{ioc_count} IOCs, {len(alerts_found)} alerts, {len(cases_found)} cases. "
            f"Recommended: {recommended}."
        )

        return AssistantResponse(
            response_type="domain_analysis",
            content=content,
            structured_data={
                "domain": domain,
                "risk_level": risk_level,
                "risk_score": round(risk_score, 3),
                "iocs": iocs_found,
                "alerts": alerts_found[:10],
                "cases": cases_found[:10],
                "ioc_count": ioc_count,
                "alert_count": len(alerts_found),
                "case_count": len(cases_found),
                "recommended_action": recommended,
            },
            confidence=min(0.3 + risk_score, 0.95),
            evidence_cited=evidence,
            reasoning=reasoning,
        )

    # ══════════════════════════════════════════════════════════════════
    #  TOOL: get_timeline()
    # ══════════════════════════════════════════════════════════════════

    def get_timeline(
        self,
        domain: str = "",
        hours_back: int = 168,
        event_type: Optional[str] = None,
        max_results: int = 50,
    ) -> AssistantResponse:
        """Get intelligence timeline events with evidence-backed results."""
        evidence: List[str] = []
        events = []

        if self.timeline_engine:
            try:
                from src.services.enterprise_soc.intelligence_timeline import TimelineQuery

                query = TimelineQuery(
                    domain=domain,
                    hours_back=hours_back,
                    event_types=[event_type] if event_type else None,
                    page_size=max_results,
                )
                found = self.timeline_engine.query_events(query)
                events = [e.to_dict() for e in found]
                evidence.append(f"Found {len(events)} timeline events")
                if events:
                    types = defaultdict(int)
                    severities = defaultdict(int)
                    for e in events:
                        types[e.get("event_type", "unknown")] += 1
                        severities[e.get("severity", "info")] += 1
                    evidence.append(f"Event types: {dict(types)}")
            except Exception as e:
                evidence.append(f"Timeline query error: {str(e)}")
        else:
            evidence.append("Timeline engine not available")

        content = f"Timeline returned {len(events)} events."
        if domain:
            content = f"Timeline for {domain} returned {len(events)} events."

        return AssistantResponse(
            response_type="timeline",
            content=content,
            structured_data={
                "events": events[:max_results],
                "total": len(events),
                "domain": domain,
                "hours_back": hours_back,
            },
            confidence=min(0.5 + len(events) * 0.01, 0.95) if self.timeline_engine else 0.0,
            evidence_cited=evidence,
            reasoning=f"Queried timeline for domain='{domain}', hours={hours_back}, type={event_type}",
        )

    # ══════════════════════════════════════════════════════════════════
    #  TOOL: generate_report()
    # ══════════════════════════════════════════════════════════════════

    def generate_report(self, report_type: str = "daily") -> AssistantResponse:
        """Generate a SOC report with evidence-backed content."""
        evidence: List[str] = []
        report_data: Dict[str, Any] = {}

        if self.reporting_engine:
            try:
                if report_type == "daily":
                    report = self.reporting_engine.generate_daily_report(
                        alert_engine=self.alert_engine,
                        case_engine=self.case_engine,
                        ioc_repo=self.ioc_repo,
                    )
                    report_data = report.to_dict() if hasattr(report, 'to_dict') else {}
                    evidence.append("Generated SOC Daily Report")
                elif report_type == "ioc":
                    if self.ioc_repo:
                        report = self.reporting_engine.generate_ioc_report(self.ioc_repo)
                        report_data = report.to_dict() if hasattr(report, 'to_dict') else {}
                        evidence.append("Generated IOC Intelligence Report")
                elif report_type == "executive":
                    report = self.reporting_engine.generate_executive_summary()
                    report_data = report.to_dict() if hasattr(report, 'to_dict') else {}
                    evidence.append("Generated Executive Summary")
                else:
                    evidence.append(f"Unknown report type: {report_type}")
            except Exception as e:
                evidence.append(f"Report generation error: {str(e)}")
        else:
            evidence.append("Reporting engine not available")

        content = f"Generated {report_type} report."
        if report_data:
            content = f"{report_type.title()} report generated successfully."

        return AssistantResponse(
            response_type="report",
            content=content,
            structured_data={"report_type": report_type, "report": report_data},
            confidence=0.7 if report_data else 0.0,
            evidence_cited=evidence,
            reasoning=f"Generated {report_type} report from available intelligence data",
        )

    # ══════════════════════════════════════════════════════════════════
    #  ORIGINAL CAPABILITIES (wrapped to use tool-based approach)
    # ══════════════════════════════════════════════════════════════════

    def summarize_investigation(
        self,
        domain: str,
        collector_results: Optional[Dict[str, Any]] = None,
        ioc_matches: Optional[List[Dict[str, Any]]] = None,
        threat_actor_info: Optional[Dict[str, Any]] = None,
        campaign_info: Optional[List[str]] = None,
    ) -> AssistantResponse:
        """Generate an investigation summary with cited evidence."""
        evidence: List[str] = []
        key_findings: List[str] = []
        iocs_found = 0
        related_actors: List[str] = []
        related_campaigns: List[str] = []

        if ioc_matches:
            iocs_found = len(ioc_matches)
            critical_count = sum(1 for m in ioc_matches if m.get("severity") == "critical")
            if critical_count > 0:
                key_findings.append(f"Found {critical_count} critical IOC matches")
                evidence.append(f"Critical IOC matches: {critical_count}")
            key_findings.append(f"Total {iocs_found} known IOCs associated with this domain")
            evidence.append(f"IOC correlation: {iocs_found} matches")

        if threat_actor_info:
            related_actors.append(threat_actor_info.get("name", "Unknown Actor"))
            key_findings.append(f"Infrastructure overlaps with threat actor: {threat_actor_info['name']}")
            evidence.append(f"Threat actor attribution: {threat_actor_info.get('confidence', 'medium')} confidence")

        if campaign_info:
            related_campaigns = campaign_info[:3]
            key_findings.append(f"Linked to {len(campaign_info)} known campaigns")
            evidence.append(f"Campaign linkage: {', '.join(campaign_info[:3])}")

        if collector_results:
            whois = collector_results.get("whois", {})
            age = whois.get("domain_age_days")
            if age is not None and age < 90:
                key_findings.append(f"Domain is young ({age} days)")
                evidence.append(f"Domain age: {age} days")
            elif age is not None and age > 365:
                key_findings.append(f"Domain is well-established ({age} days) - reduces suspicion")
                evidence.append(f"Domain age: {age} days")

            ssl = collector_results.get("ssl_certificate", {})
            if ssl.get("certificate_valid") is False:
                key_findings.append("Invalid SSL certificate detected")
                evidence.append("SSL certificate validation failed")

        risk_level = "HIGH" if any("critical" in f.lower() for f in key_findings) else \
                     "MEDIUM" if iocs_found > 0 else "LOW"
        confidence = min(0.3 + (iocs_found * 0.1), 0.95)

        reasoning = (
            f"Assessment based on {iocs_found} IOC matches, "
            f"{len(related_actors)} threat actor overlaps, "
            f"{len(related_campaigns)} campaign associations"
        )

        summary_text = (
            f"Investigation of {domain} reveals {iocs_found} IOC matches with {len(related_actors)} "
            f"potential threat actor overlaps and {len(related_campaigns)} campaign associations. "
            f"Risk level: {risk_level}."
        )

        response = AssistantResponse(
            response_type="summary",
            content=summary_text,
            structured_data=InvestigationSummary(
                domain=domain,
                title=f"Investigation Summary: {domain}",
                summary=summary_text,
                key_findings=key_findings,
                risk_assessment=f"{risk_level} Risk",
                confidence=confidence,
                evidence_cited=evidence,
                iocs_found=iocs_found,
                related_campaigns=related_campaigns,
                related_actors=related_actors,
                recommended_action="Block" if risk_level == "HIGH" else "Monitor" if risk_level == "MEDIUM" else "No action required",
            ).to_dict(),
            confidence=confidence,
            evidence_cited=evidence,
            tool_used="summarize_investigation",
            reasoning=reasoning,
        )

        self._history.append(response)
        return response

    def suggest_hunts(self, domain: str) -> AssistantResponse:
        """Suggest threat hunting queries based on domain context."""
        suggestions = []
        evidence = []
        reasoning_parts = []

        suggestions.append({
            "query": f"Find infrastructure sharing IP with {domain}",
            "reason": "Identify related domains on same infrastructure",
            "priority": "high",
        })
        suggestions.append({
            "query": f"Find domains using same registrar as {domain}",
            "reason": "Detect infrastructure clustered around same registrar",
            "priority": "medium",
        })
        suggestions.append({
            "query": f"Find certificate reuse patterns for {domain}",
            "reason": "Certificate reuse indicates shared infrastructure",
            "priority": "medium",
        })
        reasoning_parts.append(f"3 baseline hunt suggestions for {domain}")

        if self.ioc_repo:
            iocs = self.ioc_repo.find_ioc(IOCType.DOMAIN, domain)
            if iocs:
                for campaign in iocs.related_campaigns:
                    suggestions.append({
                        "query": f"Find all IOCs linked to campaign {campaign[:12]}",
                        "reason": "Expand campaign coverage",
                        "priority": "high",
                    })
                for actor in iocs.related_threat_actors:
                    suggestions.append({
                        "query": f"Find all infrastructure linked to threat actor {actor[:12]}",
                        "reason": "Map full threat actor infrastructure",
                        "priority": "high",
                    })
                reasoning_parts.append(f"Added {len(iocs.related_campaigns)} campaign and {len(iocs.related_threat_actors)} actor-specific hunts")

        evidence.append(f"Generated {len(suggestions)} hunt suggestions for {domain}")

        content = f"Suggested {len(suggestions)} threat hunting queries for {domain}. "
        content += f"{sum(1 for s in suggestions if s['priority'] == 'high')} high priority hunts identified."

        return AssistantResponse(
            response_type="hunt_suggestion",
            content=content,
            structured_data={"suggestions": suggestions[:10]},
            confidence=0.7,
            evidence_cited=evidence,
            tool_used="suggest_hunts",
            reasoning="; ".join(reasoning_parts),
        )

    def highlight_anomalies(
        self, domain: str, collector_results: Dict[str, Any],
    ) -> AssistantResponse:
        """Highlight anomalies in domain data."""
        anomalies = []
        evidence = []
        reasoning_parts = []

        whois = collector_results.get("whois", {})
        ssl = collector_results.get("ssl_certificate", {})
        geo = collector_results.get("geographic_location", {})
        http = collector_results.get("http_response", {})

        if whois.get("domain_age_days") is not None and whois["domain_age_days"] < 7:
            anomalies.append({
                "type": "new_domain", "severity": "high",
                "detail": f"Domain registered only {whois['domain_age_days']} days ago",
                "explanation": "Very young domains are a common phishing indicator",
            })
            evidence.append(f"Domain age: {whois['domain_age_days']} days")
            reasoning_parts.append(f"Young domain ({whois['domain_age_days']} days) indicates potential phishing")

        if whois.get("privacy_enabled"):
            anomalies.append({
                "type": "whois_privacy", "severity": "medium",
                "detail": "WHOIS privacy is enabled, hiding registrant information",
                "explanation": "While common for legitimate sites, privacy hides ownership",
            })
            evidence.append("WHOIS privacy enabled")
            reasoning_parts.append("WHOIS privacy hinders ownership verification")

        if ssl.get("days_remaining") is not None and ssl["days_remaining"] < 30:
            anomalies.append({
                "type": "expiring_certificate", "severity": "medium",
                "detail": f"SSL certificate expires in {ssl['days_remaining']} days",
                "explanation": "Short certificate validity can indicate operational insecurity",
            })
            evidence.append(f"Certificate expires in {ssl['days_remaining']} days")
            reasoning_parts.append("Expiring certificate suggests poor operational security")

        if geo.get("country") and whois.get("registrar_country"):
            if geo["country"] != whois.get("registrar_country"):
                anomalies.append({
                    "type": "geo_mismatch", "severity": "medium",
                    "detail": f"Hosting in {geo['country']}, registrar in {whois.get('registrar_country')}",
                    "explanation": "Cross-border hosting can indicate intent to evade jurisdiction",
                })
                evidence.append(f"Geo mismatch: hosting={geo['country']}, registrar={whois.get('registrar_country')}")
                reasoning_parts.append("Geo-location mismatch may indicate jurisdiction evasion")

        if http.get("redirect_count", 0) > 2:
            anomalies.append({
                "type": "excessive_redirects", "severity": "medium",
                "detail": f"{http['redirect_count']} redirects detected",
                "explanation": "Multiple redirects can hide the final destination",
            })
            evidence.append(f"Redirect count: {http['redirect_count']}")
            reasoning_parts.append("Excessive redirects may hide malicious destinations")

        anomaly_score = min(
            sum({"low": 0.2, "medium": 0.5, "high": 0.8}.get(a["severity"], 0)
                for a in anomalies) / max(len(anomalies), 1), 1.0,
        )
        critical_count = sum(1 for a in anomalies if a["severity"] == "high")

        summary = (
            f"Found {len(anomalies)} anomalies for {domain}: "
            f"{critical_count} critical, "
            f"{sum(1 for a in anomalies if a['severity'] == 'medium')} medium, "
            f"{sum(1 for a in anomalies if a['severity'] == 'low')} low."
        )

        return AssistantResponse(
            response_type="anomaly",
            content=summary,
            structured_data=AnomalyReport(
                domain=domain, anomalies=anomalies, anomaly_count=len(anomalies),
                overall_anomaly_score=anomaly_score, critical_anomalies=critical_count,
                summary=summary,
            ).to_dict(),
            confidence=min(0.5 + anomaly_score * 0.3, 0.95),
            evidence_cited=evidence,
            tool_used="highlight_anomalies",
            reasoning="; ".join(reasoning_parts) if reasoning_parts else "No significant anomalies detected",
        )

    def generate_executive_summary(
        self, domain: str, investigation: Optional[InvestigationSummary] = None,
    ) -> AssistantResponse:
        """Generate an executive-level summary."""
        if investigation:
            content = (
                f"Executive Summary for {domain}: {investigation.risk_assessment} Risk. "
                f"{len(investigation.key_findings)} key findings, "
                f"{investigation.iocs_found} IOCs, "
                f"{len(investigation.related_actors)} threat actor associations, "
                f"{len(investigation.related_campaigns)} campaign associations. "
                f"Recommended action: {investigation.recommended_action}."
            )
        else:
            content = (
                f"Executive Summary for {domain}: No significant findings detected. "
                f"Risk level appears LOW based on available data."
            )

        return AssistantResponse(
            response_type="executive_summary",
            content=content,
            confidence=0.6,
            evidence_cited=["Executive summary generated from available intelligence data"],
            tool_used="generate_executive_summary",
            reasoning=f"Compiled executive summary for {domain} from investigation data",
        )

    def get_history(self, limit: int = 10) -> List[AssistantResponse]:
        return self._history[-limit:]

    # ══════════════════════════════════════════════════════════════════
    #  HANDLE QUERY (Dispatch to appropriate tool or capability)
    # ══════════════════════════════════════════════════════════════════

    def handle_query(
        self,
        query_type: str,
        **kwargs,
    ) -> AssistantResponse:
        """
        Handle a natural query by dispatching to the appropriate tool.

        Supports both legacy query types and new tool names.
        """
        # Map query types to tools
        tool_map = {
            "search_ioc": self.search_ioc,
            "search_alerts": self.search_alerts,
            "search_cases": self.search_cases,
            "analyze_domain": self.analyze_domain,
            "get_timeline": self.get_timeline,
            "generate_report": self.generate_report,
            "summarize": self.summarize_investigation,
            "suggest_hunts": self.suggest_hunts,
            "anomalies": self.highlight_anomalies,
            "executive_summary": self.generate_executive_summary,
        }

        handler = tool_map.get(query_type)
        if not handler:
            return AssistantResponse(
                response_type="error",
                content=f"Unknown query type: {query_type}. Available: {', '.join(tool_map.keys())}",
                confidence=0.0,
                reasoning="Query type not recognized",
            )

        response = handler(**kwargs)
        self._history.append(response)
        return response
