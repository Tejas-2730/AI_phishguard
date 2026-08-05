"""
PhishGuard – SOC Service (Phase 2)
====================================
Business logic for the SOC Command Center:

  - get_dashboard()          – headline metrics + risk distribution + activity
  - list_alerts()            – filtered / paginated alert list
  - get_alert()              – single alert detail
  - update_alert()           – PATCH severity/status/priority/… (or resolve)
  - get_knowledge_graph()    – nodes + edges built from real DB records
  - get_threat_categories()  – phishing/malware/fraud/spam from threat intel
  - get_geography()          – country counts from intel + WHOIS + AbuseIPDB
  - get_activity_feed()      – chronological security event stream
  - get_risk_breakdown()     – risk factors for one analysis

No synthetic data: every value is computed from the database, analysis
results, threat intelligence, and ML predictions.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analysis import URLAnalysis
from app.models.ml_models import RiskScore
from app.models.soc import Alert
from app.models.threat_intel import (
    AbuseIPDBResult, SafeBrowsingResult, SSLResult,
    ThreatIntelligenceReport, VirusTotalResult, WHOISResult,
)
from app.schemas.soc_schemas import (
    ActivityFeedItem,
    AlertCountsResponse,
    AlertListResponse,
    AlertResponse,
    GraphEdge,
    GraphNode,
    KnowledgeGraphResponse,
    RiskBreakdownResponse,
    RiskFactor,
    SOCDashboardResponse,
    SystemHealth,
    ThreatCategoriesResponse,
)

# Risk band -> dashboard bucket (critical/high/medium/low)
_BAND_BUCKET: dict[str, str] = {
    "high_risk": "critical",
    "medium_risk": "high",
    "low_risk": "medium",
    "safe": "low",
}

# Risk band -> severity level for alerts & feed
_BAND_LEVEL: dict[str, str] = {
    "high_risk": "critical",
    "medium_risk": "high",
    "low_risk": "medium",
    "safe": "low",
}

_COUNTRY_NAMES: dict[str, str] = {
    "US": "United States", "IN": "India", "CN": "China", "RU": "Russia",
    "GB": "United Kingdom", "DE": "Germany", "FR": "France", "NL": "Netherlands",
    "SG": "Singapore", "HK": "Hong Kong", "JP": "Japan", "KR": "South Korea",
    "BR": "Brazil", "CA": "Canada", "AU": "Australia", "SE": "Sweden",
    "IE": "Ireland", "UA": "Ukraine", "TR": "Turkey", "PL": "Poland",
    "CZ": "Czechia", "ES": "Spain", "IT": "Italy", "CH": "Switzerland",
    "LU": "Luxembourg", "AE": "UAE", "IL": "Israel", "RO": "Romania",
    "BG": "Bulgaria", "EE": "Estonia", "FI": "Finland", "NO": "Norway",
    "DK": "Denmark", "BE": "Belgium", "AT": "Austria", "PT": "Portugal",
    "GR": "Greece", "HU": "Hungary", "LT": "Lithuania", "LV": "Latvia",
    "SK": "Slovakia", "SI": "Slovenia", "HR": "Croatia", "RS": "Serbia",
    "MX": "Mexico", "AR": "Argentina", "CL": "Chile", "CO": "Colombia",
    "PE": "Peru", "VE": "Venezuela", "ZA": "South Africa", "NG": "Nigeria",
    "EG": "Egypt", "SA": "Saudi Arabia", "ID": "Indonesia", "MY": "Malaysia",
    "TH": "Thailand", "VN": "Vietnam", "PH": "Philippines", "PK": "Pakistan",
    "BD": "Bangladesh", "TW": "Taiwan", "NZ": "New Zealand", "KE": "Kenya",
    "GH": "Ghana", "UA": "Ukraine", "KZ": "Kazakhstan", "UZ": "Uzbekistan",
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _hostname(url: str) -> str:
    try:
        return (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
    except Exception:
        return ""


def _as_utc(dt: datetime | None) -> datetime | None:
    """Coerce a (possibly naive / SQLite) datetime to timezone-aware UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _age_hours(ts: datetime) -> float:
    if ts is None:
        return 0.0
    try:
        aware = _as_utc(ts)
        return max(0.0, (datetime.now(timezone.utc) - aware).total_seconds() / 3600)
    except Exception:
        return 0.0


class SOCService:
    """Read-only analytics + alert workflow backed entirely by the DB."""

    # ──────────────────────────────────────────────────────────────────────
    # DASHBOARD
    # ──────────────────────────────────────────────────────────────────────

    async def get_dashboard(self, db: AsyncSession, period_hours: int = 24) -> SOCDashboardResponse:
        now = datetime.now(timezone.utc)
        since = now - timedelta(hours=period_hours)

        # Risk scores for every completed analysis (admin sees all)
        rows = (await db.execute(
            select(URLAnalysis, RiskScore)
            .join(RiskScore, RiskScore.analysis_id == URLAnalysis.id)
            .where(URLAnalysis.status == "completed")
        )).all()

        risk_distribution = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        high_risk_domains = 0
        active_cases = 0
        scans_today = 0
        total_scans = len(rows)

        for an, rs in rows:
            bucket = _BAND_BUCKET.get(rs.band, "low")
            risk_distribution[bucket] = risk_distribution.get(bucket, 0) + 1
            score = rs.score or 0
            if score >= 70:
                high_risk_domains += 1
            if score >= 60:
                active_cases += 1
            if an.submitted_at and _as_utc(an.submitted_at) >= since:
                scans_today += 1

        # Open alerts (not resolved/dismissed)
        open_alerts = int((await db.execute(
            select(func.count()).select_from(Alert).where(
                Alert.status.notin_(["resolved", "dismissed"])
            )
        )).scalar_one() or 0)

        # Total IOCs: distinct IPs observed + distinct flagged domains + hashes
        distinct_ips = int((await db.execute(
            select(func.count(func.distinct(AbuseIPDBResult.ip_address)))
            .where(AbuseIPDBResult.ip_address.isnot(None))
        )).scalar_one() or 0)
        distinct_domains = int((await db.execute(
            select(func.count(func.distinct(URLAnalysis.url)))
            .where(
                URLAnalysis.status == "completed",
                URLAnalysis.final_verdict.in_(["phishing", "suspicious"]),
            )
        )).scalar_one() or 0)
        total_iocs = distinct_ips + distinct_domains

        # Campaigns: distinct shared-infrastructure clusters among phishing
        # domains (grouped by the IP they resolve to). Fallback to distinct
        # registrable domains when no IP intel exists.
        phishing_rows = (await db.execute(
            select(URLAnalysis, AbuseIPDBResult.ip_address)
            .join(ThreatIntelligenceReport, ThreatIntelligenceReport.analysis_id == URLAnalysis.id)
            .join(AbuseIPDBResult, AbuseIPDBResult.report_id == ThreatIntelligenceReport.id, isouter=True)
            .where(
                URLAnalysis.status == "completed",
                URLAnalysis.final_verdict.in_(["phishing", "suspicious"]),
            )
        )).all()
        ip_clusters: dict[str, set[str]] = {}
        for an, ip in phishing_rows:
            host = _hostname(an.url) or an.url
            key = ip or host
            ip_clusters.setdefault(key, set()).add(host)
        # Count only clusters that look like campaigns (>=2 hosts on shared infra)
        campaigns = sum(1 for members in ip_clusters.values() if len(members) >= 2)
        if campaigns == 0:
            campaigns = len({_hostname(r[0].url) for r in phishing_rows})

        recent_activity = await self._recent_activity_items(db, limit=8)
        system_health = await self._system_health(db)

        return SOCDashboardResponse(
            active_cases=active_cases,
            open_alerts=open_alerts,
            total_iocs=total_iocs,
            campaigns=campaigns,
            risk_distribution=risk_distribution,
            recent_activity=[a.model_dump() for a in recent_activity],
            system_health=SystemHealth(**system_health),
            scans_today=scans_today,
            total_scans=total_scans,
            high_risk_domains=high_risk_domains,
        )

    # ──────────────────────────────────────────────────────────────────────
    # ALERTS
    # ──────────────────────────────────────────────────────────────────────

    async def list_alerts(
        self,
        db: AsyncSession,
        severity: str | None = None,
        status: str | None = None,
        search: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> AlertListResponse:
        stmt = select(Alert)
        if severity:
            stmt = stmt.where(Alert.severity == severity.lower())
        if status:
            stmt = stmt.where(Alert.status == status.lower())
        if search:
            like = f"%{search}%"
            stmt = stmt.where(
                (Alert.title.ilike(like)) | (Alert.description.ilike(like)) | (Alert.domain.ilike(like))
            )

        total = int((await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one() or 0)
        rows = (await db.execute(
            stmt.order_by(Alert.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )).scalars().all()

        items = [self._alert_to_response(a) for a in rows]
        return AlertListResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            total_pages=max(1, (total + page_size - 1) // page_size),
        )

    async def get_alert_counts(self, db: AsyncSession) -> AlertCountsResponse:
        """Return aggregate alert counts by status, priority, and source."""
        total = int((await db.execute(
            select(func.count()).select_from(Alert)
        )).scalar_one() or 0)

        by_status = {
            status_: count
            for status_, count in (await db.execute(
                select(Alert.status, func.count()).group_by(Alert.status)
            )).all()
        }
        by_priority = {
            priority: count
            for priority, count in (await db.execute(
                select(Alert.priority, func.count()).group_by(Alert.priority)
            )).all()
            if priority is not None
        }
        by_source = {
            source: count
            for source, count in (await db.execute(
                select(Alert.source, func.count()).group_by(Alert.source)
            )).all()
        }
        unresolved = int((await db.execute(
            select(func.count()).select_from(Alert).where(
                Alert.status.notin_(["resolved", "dismissed"])
            )
        )).scalar_one() or 0)

        return AlertCountsResponse(
            total=total,
            by_status=by_status,
            by_priority=by_priority,
            by_source=by_source,
            unresolved=unresolved,
        )

    async def get_alert(self, db: AsyncSession, alert_id: uuid.UUID) -> AlertResponse | None:
        alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
        return self._alert_to_response(alert) if alert else None

    async def update_alert(
        self,
        db: AsyncSession,
        alert_id: uuid.UUID,
        fields: dict[str, Any],
    ) -> AlertResponse | None:
        alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
        if not alert:
            return None

        for key, value in fields.items():
            if value is None or not hasattr(alert, key):
                continue
            setattr(alert, key, value)
        # Only manage resolved_at when status is actually being changed:
        # terminal statuses stamp it, non-terminal statuses clear it, and a
        # PATCH that touches other fields (e.g. severity) must never wipe it.
        if "status" in fields and fields["status"] is not None:
            if fields["status"] in ("resolved", "dismissed"):
                if not alert.resolved_at:
                    alert.resolved_at = datetime.now(timezone.utc)
            else:
                alert.resolved_at = None

        await db.flush()
        await db.refresh(alert)
        return self._alert_to_response(alert)

    @staticmethod
    def _alert_to_response(a: Alert) -> AlertResponse:
        return AlertResponse(
            id=a.id,
            title=a.title,
            description=a.description,
            severity=a.severity,
            priority=a.priority,
            status=a.status,
            confidence=a.confidence,
            analysis_id=a.analysis_id,
            domain=a.domain,
            source=a.source,
            recommended_action=a.recommended_action,
            resolved_by=a.resolved_by,
            resolution_notes=a.resolution_notes,
            resolved_at=a.resolved_at,
            created_at=a.created_at,
            updated_at=a.updated_at,
            age_hours=round(_age_hours(a.created_at), 2),
        )

    # ──────────────────────────────────────────────────────────────────────
    # KNOWLEDGE GRAPH
    # ──────────────────────────────────────────────────────────────────────

    async def get_knowledge_graph(self, db: AsyncSession, limit_domains: int = 60) -> KnowledgeGraphResponse:
        nodes: dict[str, GraphNode] = {}
        edges: list[GraphEdge] = []

        # Pull the highest-risk analyses so the graph stays small & relevant
        rows = (await db.execute(
            select(URLAnalysis, RiskScore)
            .join(RiskScore, RiskScore.analysis_id == URLAnalysis.id)
            .where(URLAnalysis.status == "completed")
            .order_by(RiskScore.score.desc())
            .limit(limit_domains)
        )).all()

        for an, rs in rows:
            host = _hostname(an.url) or an.url
            domain_id = f"domain:{host}"
            if domain_id not in nodes:
                nodes[domain_id] = GraphNode(
                    id=domain_id, label=host, type="domain",
                    properties={"url": an.url, "verdict": an.final_verdict or "unknown"},
                    risk_score=rs.score,
                    severity=_BAND_LEVEL.get(rs.band, "medium"),
                )

            # Threat intel for this analysis -> IP, malware, certificate
            ti = (await db.execute(
                select(ThreatIntelligenceReport).where(
                    ThreatIntelligenceReport.analysis_id == an.id
                )
            )).scalar_one_or_none()
            if not ti:
                continue

            # IP address node (AbuseIPDB, falling back to the website-intel
            # cache's resolved IPv4 so Task 3's Domain→IP edges always appear)
            ip_address = None
            ip_props: dict[str, Any] = {}
            ip_risk: int | None = None
            ip_row = (await db.execute(
                select(AbuseIPDBResult).where(AbuseIPDBResult.report_id == ti.id)
            )).scalar_one_or_none()
            if ip_row and ip_row.ip_address:
                ip_address = ip_row.ip_address
                ip_props = {
                    "country": ip_row.country_code or "",
                    "isp": ip_row.isp or "",
                    "reports": ip_row.total_reports or 0,
                }
                ip_risk = min(100, ip_row.abuse_confidence_score or 0)
            else:
                try:
                    from app.services.analysis_service import _load_intel_cache
                    cached = _load_intel_cache(an.id)
                    ipv4 = ((cached or {}).get("ip_information") or {}).get("ipv4") or []
                    if ipv4:
                        ip_address = ipv4[0]
                        ip_props = {"source": "intel_cache"}
                except Exception:
                    pass
            if ip_address:
                ip_id = f"ip:{ip_address}"
                if ip_id not in nodes:
                    nodes[ip_id] = GraphNode(
                        id=ip_id, label=ip_address, type="ip",
                        properties=ip_props,
                        risk_score=ip_risk if ip_risk is not None else 30,
                        severity="high" if (ip_risk or 0) >= 50 else "medium",
                    )
                edges.append(GraphEdge(source=domain_id, target=ip_id, relation="resolves_to"))

            # Malware / threat type node (from Google Safe Browsing)
            gsb = (await db.execute(
                select(SafeBrowsingResult).where(SafeBrowsingResult.report_id == ti.id)
            )).scalar_one_or_none()
            if gsb and gsb.is_unsafe and gsb.threat_type:
                malware_id = f"malware:{gsb.threat_type}"
                if malware_id not in nodes:
                    nodes[malware_id] = GraphNode(
                        id=malware_id, label=gsb.threat_type.replace("_", " ").title(),
                        type="malware",
                        properties={"platform": gsb.platform_type or ""},
                        severity="high",
                    )
                edges.append(GraphEdge(source=domain_id, target=malware_id, relation="observed"))

            # Certificate issuer node
            ssl = (await db.execute(
                select(SSLResult).where(SSLResult.report_id == ti.id)
            )).scalar_one_or_none()
            if ssl and ssl.issuer_org:
                cert_id = f"certificate:{ssl.issuer_org}"
                if cert_id not in nodes:
                    nodes[cert_id] = GraphNode(
                        id=cert_id, label=ssl.issuer_org, type="certificate",
                        properties={"issuer": ssl.issuer or ""},
                        severity="low",
                    )
                edges.append(GraphEdge(source=domain_id, target=cert_id, relation="uses"))

            # VirusTotal categories -> malware/actor hints
            vt = (await db.execute(
                select(VirusTotalResult).where(VirusTotalResult.report_id == ti.id)
            )).scalar_one_or_none()
            if vt and vt.malicious_count and vt.malicious_count > 0:
                vt_id = f"threat_actor:vendors"
                if vt_id not in nodes:
                    nodes[vt_id] = GraphNode(
                        id=vt_id, label=f"{vt.malicious_count} vendor detections",
                        type="threat_actor",
                        properties={"malicious": vt.malicious_count, "suspicious": vt.suspicious_count or 0},
                        severity="high",
                    )
                edges.append(GraphEdge(source=domain_id, target=vt_id, relation="attributed_to"))

        return KnowledgeGraphResponse(
            nodes=list(nodes.values()),
            edges=edges,
            node_count=len(nodes),
            edge_count=len(edges),
        )

    # ──────────────────────────────────────────────────────────────────────
    # THREAT CATEGORIES
    # ──────────────────────────────────────────────────────────────────────

    async def get_threat_categories(self, db: AsyncSession) -> ThreatCategoriesResponse:
        phishing = malware = fraud = spam = 0

        # From Google Safe Browsing threat types
        gsb_rows = (await db.execute(
            select(SafeBrowsingResult.threat_type).where(SafeBrowsingResult.is_unsafe.is_(True))
        )).all()
        for (tt,) in gsb_rows:
            t = (tt or "").upper()
            if "PHISH" in t or "SOCIAL_ENGINEERING" in t:
                phishing += 1
            elif "MALWARE" in t or "EXPLOIT" in t:
                malware += 1
            elif "FRAUD" in t:
                fraud += 1
            elif "SPAM" in t or "UNWANTED" in t:
                spam += 1
            else:
                malware += 1

        # From final verdicts (ML predictions)
        verdicts = (await db.execute(
            select(URLAnalysis.final_verdict, func.count().label("c"))
            .where(URLAnalysis.status == "completed")
            .group_by(URLAnalysis.final_verdict)
        )).all()
        verdict_map = {v: c for v, c in verdicts}
        phishing += verdict_map.get("phishing", 0)

        # From VirusTotal categories
        vt_cats = (await db.execute(
            select(VirusTotalResult.categories).where(VirusTotalResult.categories.isnot(None))
        )).all()
        for (cats,) in vt_cats:
            blob = json.dumps(cats or {}).lower()
            if "phish" in blob:
                phishing += 1
            elif "malware" in blob or "trojan" in blob or "ransomware" in blob:
                malware += 1
            elif "fraud" in blob or "scam" in blob:
                fraud += 1
            elif "spam" in blob:
                spam += 1

        total = phishing + malware + fraud + spam
        return ThreatCategoriesResponse(
            phishing=phishing, malware=malware, fraud=fraud, spam=spam, total=total,
        )

    # ──────────────────────────────────────────────────────────────────────
    # GEOGRAPHY
    # ──────────────────────────────────────────────────────────────────────

    async def get_geography(self, db: AsyncSession, limit: int = 10) -> list[dict[str, Any]]:
        counts: dict[str, int] = {}

        # AbuseIPDB country codes
        code_rows = (await db.execute(
            select(AbuseIPDBResult.country_code, func.count().label("c"))
            .where(AbuseIPDBResult.country_code.isnot(None))
            .group_by(AbuseIPDBResult.country_code)
        )).all()
        for code, c in code_rows:
            name = _COUNTRY_NAMES.get((code or "").upper(), (code or "").upper())
            counts[name] = counts.get(name, 0) + int(c)

        # WHOIS registrant countries
        whois_rows = (await db.execute(
            select(WHOISResult.registrant_country, func.count().label("c"))
            .where(WHOISResult.registrant_country.isnot(None))
            .group_by(WHOISResult.registrant_country)
        )).all()
        for country, c in whois_rows:
            counts[country] = counts.get(country, 0) + int(c)

        # Geographic location from cached website-intel reports (rich country names)
        try:
            import glob as _glob
            from pathlib import Path
            cache_dir = Path(__file__).resolve().parents[2] / "intel_cache"
            for f in sorted(_glob.glob(str(cache_dir / "*.json")))[:200]:
                try:
                    data = json.loads(Path(f).read_text(encoding="utf-8"))
                    geo = (data or {}).get("geographic_location") or {}
                    country = geo.get("country")
                    if country:
                        counts[country] = counts.get(country, 0) + 1
                except Exception:
                    continue
        except Exception:
            pass

        total = sum(counts.values()) or 1
        points = [
            {"country": country, "count": c, "percentage": round(c / total * 100, 1)}
            for country, c in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:limit]
        ]
        return points

    # ──────────────────────────────────────────────────────────────────────
    # ACTIVITY FEED
    # ──────────────────────────────────────────────────────────────────────

    async def get_activity_feed(self, db: AsyncSession, limit: int = 20) -> list[dict[str, Any]]:
        items = await self._recent_activity_items(db, limit=limit)
        return [i.model_dump() for i in items]

    async def _recent_activity_items(self, db: AsyncSession, limit: int = 20) -> list[ActivityFeedItem]:
        events: list[ActivityFeedItem] = []
        seen: set[str] = set()

        # 1. Recent completed scans
        scans = (await db.execute(
            select(URLAnalysis, RiskScore)
            .join(RiskScore, RiskScore.analysis_id == URLAnalysis.id, isouter=True)
            .where(URLAnalysis.status == "completed")
            .order_by(URLAnalysis.completed_at.desc().nullslast())
            .limit(limit)
        )).all()
        for an, rs in scans:
            host = _hostname(an.url) or an.url
            severity = _BAND_LEVEL.get(rs.band if rs else "low", "info")
            if an.final_verdict == "phishing":
                event = f"ML classified {host} as malicious"
                etype, sev = "scan", "critical"
            elif an.final_verdict == "suspicious":
                event = f"ML flagged {host} as suspicious"
                etype, sev = "scan", "high"
            else:
                event = f"Completed scan for {host}"
                etype, sev = "scan", severity
            key = f"{an.id}"
            if key not in seen:
                events.append(ActivityFeedItem(
                    id=str(an.id), time=an.completed_at.isoformat() if an.completed_at else "",
                    event=event, type=etype, severity=sev, domain=host,
                ))
                seen.add(key)

        # 2. Recent alerts
        alerts = (await db.execute(
            select(Alert).order_by(Alert.created_at.desc()).limit(limit)
        )).scalars().all()
        for a in alerts:
            key = f"alert:{a.id}"
            if key not in seen:
                events.append(ActivityFeedItem(
                    id=key, time=a.created_at.isoformat(),
                    event=f"New {a.severity} alert: {a.title}",
                    type="alert", severity=a.severity, domain=a.domain,
                ))
                seen.add(key)

        # 3. Threat-intel matches
        ti_rows = (await db.execute(
            select(ThreatIntelligenceReport, URLAnalysis.url)
            .join(URLAnalysis, URLAnalysis.id == ThreatIntelligenceReport.analysis_id)
            .where(ThreatIntelligenceReport.threat_count > 0)
            .order_by(ThreatIntelligenceReport.created_at.desc())
            .limit(limit)
        )).all()
        for ti, url in ti_rows:
            host = _hostname(url) or url
            key = f"ti:{ti.id}"
            if key not in seen:
                events.append(ActivityFeedItem(
                    id=key, time=ti.created_at.isoformat(),
                    event=f"Threat intelligence matched {ti.threat_count} indicators for {host}",
                    type="intel", severity="high", domain=host,
                ))
                seen.add(key)

        # Sort by time desc (alerts may lack exact ordering vs scans)
        events.sort(key=lambda e: e.time, reverse=True)
        return events[:limit]

    # ──────────────────────────────────────────────────────────────────────
    # RISK BREAKDOWN
    # ──────────────────────────────────────────────────────────────────────

    async def get_risk_breakdown(self, db: AsyncSession, analysis_id: uuid.UUID) -> RiskBreakdownResponse | None:
        rs = (await db.execute(select(RiskScore).where(RiskScore.analysis_id == analysis_id))).scalar_one_or_none()
        if not rs:
            return None

        factors: list[RiskFactor] = []
        for reason in (rs.reasons or []):
            # Reasons look like "+25 Redacted WHOIS Registry Details"
            impact = 0.0
            name = str(reason).strip()
            if name.startswith("+"):
                parts = name.split(" ", 1)
                try:
                    impact = float(parts[0].lstrip("+"))
                except ValueError:
                    impact = 0.0
                name = parts[1] if len(parts) > 1 else parts[0]
            elif name.startswith("-"):
                parts = name.split(" ", 1)
                try:
                    impact = -float(parts[0].lstrip("-"))
                except ValueError:
                    impact = 0.0
                name = parts[1] if len(parts) > 1 else parts[0]
            factors.append(RiskFactor(name=name[:160], impact=round(impact, 1)))

        return RiskBreakdownResponse(
            score=rs.score,
            level=_BAND_LEVEL.get(rs.band, "LOW").upper(),
            factors=factors,
            ml_contribution=rs.ml_contribution,
            ti_contribution=rs.ti_contribution,
            heuristic_contribution=rs.heuristic_contribution,
        )

    # ──────────────────────────────────────────────────────────────────────
    # SYSTEM HEALTH
    # ──────────────────────────────────────────────────────────────────────

    async def _system_health(self, db: AsyncSession) -> dict[str, str]:
        health: dict[str, str] = {"database": "healthy", "ml_service": "healthy", "threat_intelligence": "healthy"}

        # Database
        try:
            await db.execute(text("SELECT 1"))
        except Exception:
            health["database"] = "degraded"

        # ML service: models registered / risk rows present
        try:
            model_count = int((await db.execute(
                select(func.count()).select_from(RiskScore)
            )).scalar_one() or 0)
            if model_count == 0:
                health["ml_service"] = "degraded"
        except Exception:
            health["ml_service"] = "degraded"

        # Threat intelligence
        try:
            ti_count = int((await db.execute(
                select(func.count()).select_from(ThreatIntelligenceReport)
            )).scalar_one() or 0)
            if ti_count == 0:
                health["threat_intelligence"] = "degraded"
        except Exception:
            health["threat_intelligence"] = "degraded"

        return health
