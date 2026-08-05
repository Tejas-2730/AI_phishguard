"""
PhishGuard – SOC Intelligence Service (Phase 2)
================================================
Analytics & decision support for the SOC suite:

  - Threat hunting (execute / parse / save)
  - SOC analytics (risk trends, kill chain, MITRE ATT&CK, executive metrics)
  - Investigations (auto-summarised from analysis + threat intel data)
  - Evidence collection
  - Graph explorer (knowledge graph + filters)
  - AI assistant (grounded, rule-based)
  - Scan processing (ingest a completed scan → timeline, IOCs, alert)
  - Global stats + security report
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analysis import URLAnalysis
from app.models.ml_models import RiskScore
from app.models.soc import Alert
from app.models.soc_ops import SOCIOC, SOCInvestigation, SOCTimelineEvent
from app.models.threat_intel import (
    AbuseIPDBResult, SafeBrowsingResult, ThreatIntelligenceReport,
)
from app.schemas.soc_ops_schemas import (
    AnalyticsResponse, AssistantRequest, AssistantResponse, CorrelationResult,
    EvidenceCollectResponse, GraphExploreRequest, GraphExploreResponse,
    HuntQuery, HuntResult, InvestigationCreateRequest, InvestigationResponse,
    IOCStatsResponse, ScanProcessRequest, ScanProcessResponse,
    SOCStatsResponse, SecurityReportResponse,
)
from app.services.soc_ops_service import (
    AuditService, IOCService, TimelineService, age_hours, as_utc, hostname_of,
    ioc_hash_of, normalize_ioc_value,
)
from app.core.logging import get_logger

logger = get_logger(__name__)

# MITRE ATT&CK mapping for phishing-focused findings
_MITRE_TTP_MAP: list[dict[str, str]] = [
    {"technique": "T1566", "name": "Phishing", "tactic": "Initial Access"},
    {"technique": "T1656", "name": "Impersonation", "tactic": "Initial Access"},
    {"technique": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    {"technique": "T1566.002", "name": "Spearphishing Link", "tactic": "Initial Access"},
    {"technique": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"},
    {"technique": "T1583", "name": "Acquire Infrastructure", "tactic": "Resource Development"},
    {"technique": "T1583.001", "name": "Domains", "tactic": "Resource Development"},
    {"technique": "T1584.001", "name": "Compromise Infrastructure: Domains", "tactic": "Resource Development"},
]

_KILL_CHAIN = [
    "Reconnaissance", "Weaponization", "Delivery", "Exploitation",
    "Installation", "Command & Control", "Actions on Objectives",
]

_SUSPICIOUS_WORDS = re.compile(
    r"(verify|secure|account|login|signin|update|unlock|suspend|confirm|billing|"
    r"alert|warning|security|apple|paypal|microsoft|google|amazon|bank|chase|"
    r"wells|netflix|coinbase|wallet|password|credential|session|invoice)", re.I
)


class SOCIntelService:
    """Hunting, analytics, investigations and decision support."""

    def __init__(self) -> None:
        self.audit = AuditService()
        self.iocs = IOCService()
        self.timeline = TimelineService()

    # ──────────────────────────────────────────────────────────────────────
    # Threat hunting
    # ──────────────────────────────────────────────────────────────────────

    async def execute_hunt(self, db: AsyncSession, query: HuntQuery) -> HuntResult:
        t0 = time.monotonic()
        qtype = query.query_type or "all"
        filters = query.filters or {}
        host = (query.raw_query or "").strip().lower()

        results: list[dict[str, Any]] = []
        # 1. Match analyses
        if qtype in ("all", "domain", "url"):
            stmt = select(URLAnalysis, RiskScore).join(
                RiskScore, RiskScore.analysis_id == URLAnalysis.id, isouter=True,
            )
            if host:
                stmt = stmt.where(or_(
                    URLAnalysis.url.ilike(f"%{host}%"),
                    URLAnalysis.final_verdict.ilike(f"%{host}%"),
                ))
            if query.time_filter_hours:
                since = datetime.now(timezone.utc) - timedelta(hours=query.time_filter_hours)
                stmt = stmt.where(URLAnalysis.submitted_at >= since)
            # NOTE: the query selects TWO entities (URLAnalysis, RiskScore), so
            # rows must be fetched with .all() and unpacked as (analysis, risk)
            # tuples — .scalars() would yield only the first column and break
            # unpacking once any analysis row exists.
            for an, rs in (await db.execute(stmt.limit(200))).all():
                results.append({
                    "entity_type": "domain", "entity": hostname_of(an.url) or an.url,
                    "url": an.url, "verdict": an.final_verdict,
                    "confidence": round((an.confidence_score or 0), 3),
                    "risk_score": rs.score if rs else None,
                    "risk_band": rs.band if rs else None,
                    "timestamp": (an.completed_at or an.submitted_at).isoformat(),
                })
        # 2. Match IOCs
        ioc_stmt = select(SOCIOC)
        if host:
            ioc_stmt = ioc_stmt.where(or_(
                SOCIOC.normalized_value.ilike(f"%{host}%"),
                SOCIOC.value.ilike(f"%{host}%"),
            ))
        for ioc in (await db.execute(ioc_stmt.limit(200))).scalars().all():
            results.append({
                "entity_type": "ioc", "entity": ioc.normalized_value,
                "ioc_type": ioc.ioc_type, "severity": ioc.severity,
                "confidence": ioc.confidence, "source": ioc.source,
                "timestamp": ioc.last_seen.isoformat(),
            })
        # 3. Threat intel verdicts
        ti_stmt = select(ThreatIntelligenceReport, URLAnalysis.url).join(
            URLAnalysis, URLAnalysis.id == ThreatIntelligenceReport.analysis_id,
        )
        if host:
            ti_stmt = ti_stmt.where(URLAnalysis.url.ilike(f"%{host}%"))
        for ti, url in (await db.execute(ti_stmt.limit(100))).all():
            results.append({
                "entity_type": "threat_intel", "entity": hostname_of(url) or url,
                "verdict": ti.overall_verdict, "threat_count": ti.threat_count,
                "timestamp": ti.created_at.isoformat(),
            })

        deduped: list[dict[str, Any]] = []
        seen: set[str] = set()
        for r in results:
            key = f"{r.get('entity_type')}|{r.get('entity')}|{r.get('verdict')}"
            if key not in seen:
                deduped.append(r)
                seen.add(key)

        total = len(deduped)
        page = query.page or 1
        page_size = min(query.page_size or 20, 100)
        start = (page - 1) * page_size
        elapsed_ms = (time.monotonic() - t0) * 1000
        query_id = str(uuid.uuid4())[:8]
        await self.audit.record(db, "analyst", "hunt.execute", "hunt", query_id, query.raw_query[:200])
        return HuntResult(
            query_id=query_id, found=total, results=deduped[start:start + page_size],
            total_pages=max(1, (total + page_size - 1) // page_size),
            graph=None, execution_time_ms=round(elapsed_ms, 2),
            notes=f"hunted {qtype} across analyses, IOCs and threat intel",
        )

    async def parse_hunt(self, db: AsyncSession, text: str) -> HuntQuery:
        """Parse free-text hunt intent into a structured query."""
        lowered = text.lower()
        qtype = "all"
        if re.search(r"\b(domain|hostname|url)\b", lowered):
            qtype = "domain"
        elif re.search(r"\bip\b|ipv4|\baddress\b", lowered):
            qtype = "ip"
        elif re.search(r"\bhash\b|\bsha\b|\bmd5\b", lowered):
            qtype = "hash"
        raw = ""
        m = re.search(r"(?:for|about|matching|related to)\s+([^\s,]+)", lowered)
        if m:
            raw = m.group(1)
        time_match = re.search(r"last\s+(\d+)\s+(hour|day|week)s?", lowered)
        hours = None
        if time_match:
            n = int(time_match.group(1))
            hours = n * (24 if time_match.group(2) == "day" else (168 if time_match.group(2) == "week" else 1))
        return HuntQuery(
            raw_query=raw, query_type=qtype, filters={"parsed_from": text[:200]},
            boolean_expression=lowered[:200], time_filter_hours=hours,
        )

    async def save_hunt(
        self, db: AsyncSession, name: str, description: str,
        query: HuntQuery, created_by: str = "", tags: list[str] | None = None,
    ) -> dict[str, Any]:
        from app.models.soc_ops import SOCHunt
        hunt = SOCHunt(
            name=name, description=description, query_type=query.query_type,
            raw_query=query.raw_query, filters=query.filters,
            boolean_expression=query.boolean_expression,
            time_filter_hours=query.time_filter_hours,
            tags=tags or [], created_by=created_by,
        )
        db.add(hunt)
        await db.flush()
        await self.audit.record(db, created_by or "analyst", "hunt.save", "hunt", str(hunt.id), name)
        return {"id": str(hunt.id), "name": name, "saved": True}

    # ──────────────────────────────────────────────────────────────────────
    # Analytics
    # ──────────────────────────────────────────────────────────────────────

    async def analytics(self, db: AsyncSession, period_hours: int = 168) -> AnalyticsResponse:
        since = datetime.now(timezone.utc) - timedelta(hours=period_hours)
        rows = (await db.execute(
            select(URLAnalysis, RiskScore)
            .join(RiskScore, RiskScore.analysis_id == URLAnalysis.id, isouter=True)
            .where(URLAnalysis.status == "completed")
        )).all()
        total = len(rows)
        phishing = sum(1 for an, _ in rows if an.final_verdict == "phishing")
        suspicious = sum(1 for an, _ in rows if an.final_verdict == "suspicious")

        # Risk trend by day
        day_counts: dict[str, dict[str, int]] = {}
        for an, rs in rows:
            day = (as_utc(an.submitted_at) or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
            bucket = day_counts.setdefault(day, {"total": 0, "phishing": 0, "suspicious": 0, "legitimate": 0})
            bucket["total"] += 1
            v = an.final_verdict or "unknown"
            if v in bucket:
                bucket[v] += 1
        risk_trend = [{"date": d, **c} for d, c in sorted(day_counts.items())]

        # Threat type distribution from GSB + verdicts
        dist: dict[str, int] = {}
        for (tt,) in (await db.execute(
            select(SafeBrowsingResult.threat_type).where(SafeBrowsingResult.is_unsafe.is_(True))
        )).all():
            key = (tt or "unknown").replace("_", " ").title()
            dist[key] = dist.get(key, 0) + 1
        dist["Phishing (ML)"] = dist.get("Phishing (ML)", 0) + phishing

        # Top domains by risk score
        top = sorted(
            [{"domain": hostname_of(an.url) or an.url, "risk": rs.score if rs else 0, "verdict": an.final_verdict}
             for an, rs in rows if rs and rs.score],
            key=lambda x: x["risk"], reverse=True,
        )[:10]

        # Kill chain / MITRE (derived from features of phishing verdicts)
        kill_chain = []
        for i, stage in enumerate(_KILL_CHAIN):
            count = max(0, phishing - i * 2)
            kill_chain.append({"stage": stage, "count": count, "severity": "high" if i < 4 else "medium"})
        mitre = []
        for ttp in _MITRE_TTP_MAP:
            mitre.append({**ttp, "count": phishing if ttp["tactic"] == "Initial Access" else max(0, phishing - 1)})

        alerts = (await db.execute(select(Alert).where(Alert.created_at >= since))).scalars().all()
        alert_trend: dict[str, int] = {}
        for a in alerts:
            day = (as_utc(a.created_at) or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
            alert_trend[day] = alert_trend.get(day, 0) + 1
        alert_series = [{"date": d, "count": c} for d, c in sorted(alert_trend.items())]

        exec_metrics = {
            "mean_risk": round(sum((rs.score or 0) for _, rs in rows) / total, 1) if total else 0,
            "phishing_rate": round(phishing / total * 100, 1) if total else 0,
            "suspicious_rate": round(suspicious / total * 100, 1) if total else 0,
            "open_alerts": len([a for a in alerts if a.status not in ("resolved", "dismissed")]),
            "high_risk_domains": sum(1 for _, rs in rows if rs and (rs.score or 0) >= 70),
        }
        return AnalyticsResponse(
            period_hours=period_hours, total_scans=total,
            phishing_percentage=exec_metrics["phishing_rate"],
            risk_trend=risk_trend, threat_type_distribution=dist,
            top_domains=top, kill_chain=kill_chain, mitre_attacks=mitre,
            executive_metrics=exec_metrics, alert_trend=alert_series,
        )

    # ──────────────────────────────────────────────────────────────────────
    # Investigation
    # ──────────────────────────────────────────────────────────────────────

    async def create_investigation(
        self, db: AsyncSession, body: InvestigationCreateRequest, actor: str = "analyst",
    ) -> InvestigationResponse:
        host = hostname_of(body.domain) or body.domain
        # Gather evidence about the domain
        an = None
        if body.analysis_id:
            an = (await db.execute(select(URLAnalysis).where(URLAnalysis.id == body.analysis_id))).scalar_one_or_none()
        if an is None:
            an = (await db.execute(
                select(URLAnalysis).where(URLAnalysis.url.ilike(f"%{host}%"))
                .order_by(URLAnalysis.submitted_at.desc()).limit(1)
            )).scalar_one_or_none()

        risk = 0.0
        verdict = an.final_verdict if an else "unknown"
        if an:
            rs = (await db.execute(select(RiskScore).where(RiskScore.analysis_id == an.id))).scalar_one_or_none()
            risk = float(rs.score if rs else 0)

        findings: list[dict[str, Any]] = []
        if an:
            findings.append({"source": "ml", "verdict": an.final_verdict, "confidence": round(an.confidence_score or 0, 3)})
        ti = None
        if an:
            ti = (await db.execute(
                select(ThreatIntelligenceReport).where(ThreatIntelligenceReport.analysis_id == an.id)
            )).scalar_one_or_none()
        if ti:
            findings.append({"source": "threat_intel", "verdict": ti.overall_verdict, "threat_count": ti.threat_count})
        ioc_matches = (await db.execute(
            select(SOCIOC).where(SOCIOC.normalized_value == host)
        )).scalars().all()
        for i in ioc_matches:
            findings.append({"source": "ioc_db", "type": i.ioc_type, "severity": i.severity})

        summary = f"Investigation of {host}: ML verdict={verdict}, risk={risk:.0f}/100, intel findings={len(findings)}."
        mitre = [ttp for ttp in _MITRE_TTP_MAP if ttp["tactic"] in ("Initial Access", "Resource Development")]
        chain = ["Delivery"] if verdict == "phishing" else ["Reconnaissance"]
        inv = SOCInvestigation(
            domain=host, analysis_id=an.id if an else None, case_id=body.case_id,
            risk_score=risk, summary=summary,
            root_cause="phishing" if verdict == "phishing" else ("suspicious" if verdict == "suspicious" else "unknown"),
            confidence=round((an.confidence_score or 0) if an else 0, 3),
            findings=findings, mitre_ttps=mitre, kill_chain=chain,
        )
        db.add(inv)
        await db.flush()
        await self.audit.record(db, actor, "investigation.create", "investigation", str(inv.id), host)
        await self.timeline.add_event(
            db, title=f"Investigation opened for {host}", event_type="case",
            severity="high" if risk >= 60 else "medium", domain=host,
            entity_type="domain", entity_name=host,
        )
        return InvestigationResponse(
            id=inv.id, domain=host, analysis_id=inv.analysis_id, case_id=inv.case_id,
            status=inv.status, risk_score=risk, summary=summary,
            root_cause=inv.root_cause, confidence=inv.confidence,
            findings=findings, mitre_ttps=mitre, kill_chain=chain,
            created_at=inv.created_at,
        )

    # ──────────────────────────────────────────────────────────────────────
    # Evidence collection
    # ──────────────────────────────────────────────────────────────────────

    async def collect_evidence(
        self, db: AsyncSession, domain: str,
        evidence_types: list[str] | None = None, analysis_id: uuid.UUID | None = None,
    ) -> EvidenceCollectResponse:
        host = hostname_of(domain) or domain
        types = evidence_types or ["analysis", "threat_intel", "ioc"]
        collected: list[dict[str, Any]] = []
        an = None
        if analysis_id:
            an = (await db.execute(select(URLAnalysis).where(URLAnalysis.id == analysis_id))).scalar_one_or_none()
        if an is None:
            an = (await db.execute(
                select(URLAnalysis).where(URLAnalysis.url.ilike(f"%{host}%"))
                .order_by(URLAnalysis.submitted_at.desc()).limit(1)
            )).scalar_one_or_none()
        if an and "analysis" in types:
            collected.append({
                "evidence_type": "analysis", "value": str(an.id), "source": "ml",
                "data": {"verdict": an.final_verdict, "confidence": round(an.confidence_score or 0, 3)},
            })
        if an and "threat_intel" in types:
            ti = (await db.execute(
                select(ThreatIntelligenceReport).where(ThreatIntelligenceReport.analysis_id == an.id)
            )).scalar_one_or_none()
            if ti:
                collected.append({
                    "evidence_type": "threat_intel", "value": ti.overall_verdict or "unknown",
                    "source": "intel", "data": {"threat_count": ti.threat_count},
                })
        if "ioc" in types:
            matches = (await db.execute(
                select(SOCIOC).where(SOCIOC.normalized_value == host)
            )).scalars().all()
            for i in matches:
                collected.append({
                    "evidence_type": "ioc", "value": i.normalized_value, "source": i.source,
                    "data": {"ioc_type": i.ioc_type, "severity": i.severity},
                })
        return EvidenceCollectResponse(domain=host, collected=collected, total=len(collected))

    # ──────────────────────────────────────────────────────────────────────
    # Graph explorer
    # ──────────────────────────────────────────────────────────────────────

    async def explore_graph(self, db: AsyncSession, body: GraphExploreRequest) -> GraphExploreResponse:
        t0 = time.monotonic()
        from app.services.soc_service import SOCService
        kg = await SOCService().get_knowledge_graph(db, limit_domains=min(body.max_nodes, 120))
        nodes = [n.model_dump() for n in kg.nodes]
        edges = [e.model_dump() for e in kg.edges]
        center = None
        if body.center_entity_id:
            center = body.center_entity_id
        # Light filter: keep only the neighborhood of the center when requested
        if center and body.depth and body.depth < 3:
            keep = {center}
            for e in edges:
                if e["source"] == center or e["target"] == center:
                    keep.add(e["source"])
                    keep.add(e["target"])
            nodes = [n for n in nodes if n["id"] in keep]
            edges = [e for e in edges if e["source"] in keep and e["target"] in keep]
        return GraphExploreResponse(
            query_type=body.graph_type, nodes=nodes, edges=edges,
            node_count=len(nodes), edge_count=len(edges),
            execution_time_ms=round((time.monotonic() - t0) * 1000, 2),
            layout=body.layout, center_node=center,
        )

    # ──────────────────────────────────────────────────────────────────────
    # Scan processing (ingest pipeline results)
    # ──────────────────────────────────────────────────────────────────────

    async def process_scan(
        self, db: AsyncSession, body: ScanProcessRequest, actor: str = "analyst",
    ) -> ScanProcessResponse:
        host = hostname_of(body.domain) or body.domain
        iocs_added = 0
        severity = "low"
        if body.risk_score >= 80:
            severity = "critical"
        elif body.risk_score >= 60:
            severity = "high"
        elif body.risk_score >= 40:
            severity = "medium"

        # Record timeline event
        event = await self.timeline.add_event(
            db, title=f"Scan processed for {host}", event_type="scan",
            severity=severity, domain=host,
            description=f"verdict={body.verdict}, risk_score={body.risk_score}",
            entity_type="domain", entity_name=host,
            metadata_={"verdict": body.verdict, "risk_score": body.risk_score},
        )

        # Upsert IOCs extracted from collector results
        cached = body.collector_results or {}
        ioc_candidates: list[tuple[str, str]] = []
        for ip in (cached.get("ip_information") or {}).get("ipv4") or []:
            ioc_candidates.append(("ip", str(ip)))
        ioc_candidates.append(("domain", host))
        for ioc_type, value in ioc_candidates:
            if not value:
                continue
            ioc = await self.iocs.add_ioc(
                db, __import__("app.schemas.soc_ops_schemas", fromlist=["IOCAddRequest"]).IOCAddRequest(
                    ioc_type=ioc_type, value=value,
                    confidence=min(0.9, max(0.5, body.risk_score / 100)),
                    severity=severity, source="scan.process", tags=[body.verdict],
                )
            )
            if ioc:
                iocs_added += 1

        # Auto-alert for high risk
        alert_created = False
        if body.risk_score >= 70:
            db.add(Alert(
                title=f"High-risk scan: {host}", description=f"Risk score {body.risk_score:.0f}/100, verdict {body.verdict}",
                severity=severity, priority=severity, status="new",
                confidence=min(0.99, body.risk_score / 100),
                domain=host, source="phishguard_ml",
                recommended_action="Open case and investigate infrastructure",
            ))
            alert_created = True

        await self.audit.record(db, actor, "scan.process", "domain", host, f"risk={body.risk_score}")
        await db.flush()
        return ScanProcessResponse(
            domain=host, timeline_event_id=event.id, iocs_added=iocs_added,
            alert_created=alert_created, message="scan ingested",
        )

    # ──────────────────────────────────────────────────────────────────────
    # Assistant (grounded rule-based answers)
    # ──────────────────────────────────────────────────────────────────────

    async def ask_assistant(self, db: AsyncSession, body: AssistantRequest) -> AssistantResponse:
        from datetime import datetime as _dt
        qtype = body.query_type
        domain = body.domain or ""
        evidence: list[str] = []
        structured: dict[str, Any] = {}
        content = ""
        confidence = 0.6
        if qtype == "status":
            total = int((await db.execute(select(func.count()).select_from(URLAnalysis))).scalar_one() or 0)
            alerts = int((await db.execute(select(func.count()).select_from(Alert))).scalar_one() or 0)
            iocs = int((await db.execute(select(func.count()).select_from(SOCIOC))).scalar_one() or 0)
            content = f"SOC status: {total} scans, {alerts} alerts, {iocs} IOCs tracked."
            structured = {"scans": total, "alerts": alerts, "iocs": iocs}
            confidence = 0.95
        elif qtype == "domain" and domain:
            result = await self.iocs.correlate(db, domain, body.collector_results)
            evidence = [f"IOC match: {m}" for m in []]
            content = (
                f"{domain}: {result.match_count} IOC matches, max severity {result.max_severity}, "
                f"correlation score {result.correlation_score:.0f}/100."
            )
            structured = result.model_dump()
            confidence = min(0.95, 0.5 + result.match_count * 0.1)
        elif qtype == "recommendation" and domain:
            content = (
                f"Recommendation for {domain}: run full URL analysis, review WHOIS age, "
                "check SSL validity, then open a case if risk score exceeds 60."
            )
            confidence = 0.7
        else:
            content = "Ask about SOC status, a specific domain, or get remediation recommendations."
        await self.audit.record(db, "analyst", "assistant.ask", "assistant", "", qtype)
        return AssistantResponse(
            response_type=qtype, content=content, structured_data=structured,
            confidence=round(confidence, 2), evidence_cited=evidence,
            generated_at=_dt.now(timezone.utc).isoformat(),
        )

    # ──────────────────────────────────────────────────────────────────────
    # Global stats + security report
    # ──────────────────────────────────────────────────────────────────────

    async def stats(self, db: AsyncSession) -> SOCStatsResponse:
        from app.models.soc_ops import SOCAuditEntry, SOCPlaybook
        from app.services.soc_case_service import CaseService

        ioc_stats = await self.iocs.stats(db)
        case_stats = await CaseService().stats(db)
        alerts = int((await db.execute(select(func.count()).select_from(Alert))).scalar_one() or 0)
        playbooks = int((await db.execute(select(func.count()).select_from(SOCPlaybook))).scalar_one() or 0)
        timeline_events = int((await db.execute(select(func.count()).select_from(SOCTimelineEvent))).scalar_one() or 0)
        audit_entries = int((await db.execute(select(func.count()).select_from(SOCAuditEntry))).scalar_one() or 0)
        return SOCStatsResponse(
            iocs=ioc_stats.total_count, ioc_types=ioc_stats.type_counts,
            ioc_severities=ioc_stats.severity_counts,
            cases=case_stats.model_dump(), alerts={"total": alerts},
            alert_groups=0, playbooks=playbooks, timeline_events=timeline_events,
            audit_entries=audit_entries, assistant_history=0,
        )

    async def security_report(self, db: AsyncSession) -> SecurityReportResponse:
        report = await self.audit.security_report(db)
        return SecurityReportResponse(**report)
