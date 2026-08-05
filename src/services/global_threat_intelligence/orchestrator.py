"""
PhishGuard AI – Global Threat Intelligence Orchestrator
=========================================================
Main service tying together all Phase 9 components.

Integrates with and builds on top of:
  - Phase 8: Historical Intelligence Service
  - Evidence Engine, Trust Engine, Intelligence Fusion Engine

This orchestrator provides a unified interface for all
Global Threat Intelligence Platform capabilities.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntity,
    GlobalEntityType,
    GlobalRelationType,
)
from src.services.global_threat_intelligence.threat_actor_model import (
    ThreatActorEngine,
    ThreatActor,
)
from src.services.global_threat_intelligence.infrastructure_fingerprinting import (
    InfrastructureFingerprintEngine,
    InfrastructureFingerprint,
)
from src.services.global_threat_intelligence.attack_lifecycle import (
    AttackLifecycleEngine,
    AttackLifecycle,
)
from src.services.global_threat_intelligence.threat_clustering import (
    ThreatClusteringEngine,
    ThreatCluster,
)
from src.services.global_threat_intelligence.attack_attribution import (
    AttackAttributionEngine,
    AttributionResult,
)
from src.services.global_threat_intelligence.ttp_mapping import (
    TTPMappingEngine,
    MITRETechnique,
)
from src.services.global_threat_intelligence.analyst_workbench import (
    AnalystWorkbenchEngine,
    InvestigationReport,
)
from src.services.global_threat_intelligence.global_correlation import (
    GlobalCorrelationEngine,
    CorrelationResult,
)
from src.services.global_threat_intelligence.recommendation_engine import (
    IntelligenceRecommendationEngine,
    IntelligenceRecommendation,
)
from src.services.global_threat_intelligence.investigation_api import (
    InvestigationAPIService,
    InvestigationQuery,
    InvestigationResult,
)
from src.services.global_threat_intelligence.threat_viz import (
    ThreatVisualizationEngine,
    ThreatGraphViz,
    ThreatActorNetworkViz,
    ClusterExplorerViz,
)
from src.services.global_threat_intelligence.threat_performance import (
    ThreatPerformanceEngine,
    ThreatCacheManager,
)
from src.services.global_threat_intelligence.threat_security import (
    ThreatSecurityEngine,
    IntegrityCheck,
    AuditEntry,
)
from src.services.global_threat_intelligence.threat_reporting import (
    ThreatReportingEngine,
    ThreatIntelligenceReport,
    ExecutiveReport,
    SOCInvestigationReport,
)

logger = logging.getLogger(__name__)


class GlobalThreatIntelligenceService:
    """
    Main orchestrator for all Phase 9 Global Threat Intelligence capabilities.

    This service is the primary entry point. It coordinates:
      1. The Global Intelligence Graph (expanded from Phase 8 KG)
      2. Emergent Threat Actor profiling
      3. Infrastructure Fingerprinting
      4. Attack Lifecycle modeling
      5. Threat Clustering
      6. Attack Attribution
      7. TTP Mapping (MITRE ATT&CK, CAPEC, CWE)
      8. Analyst Workbench (investigation reports)
      9. Global Correlation Engine
      10. Intelligence Recommendations
      11. Investigation API queries
      12. Threat Visualization
      13. Performance optimization
      14. Security validation & audit
      15. Enterprise Reporting

    Integrates with Phase 8's HistoricalIntelligenceService as a data source.
    """

    def __init__(
        self,
        historical_service: Any = None,
    ) -> None:
        self.historical_service = historical_service

        # Core graph
        self.global_graph = GlobalIntelligenceGraph()

        # Engines
        self.actor_engine = ThreatActorEngine(self.global_graph)
        self.fingerprint_engine = InfrastructureFingerprintEngine()
        self.lifecycle_engine = AttackLifecycleEngine()
        self.cluster_engine = ThreatClusteringEngine(self.global_graph)
        self.attribution_engine = AttackAttributionEngine(self.global_graph, self.actor_engine)
        self.ttp_engine = TTPMappingEngine()
        self.workbench_engine = AnalystWorkbenchEngine(self.global_graph)
        self.correlation_engine = GlobalCorrelationEngine(self.global_graph, self.fingerprint_engine)
        self.recommendation_engine = IntelligenceRecommendationEngine()

        # API service
        self.investigation_api = InvestigationAPIService(
            global_graph=self.global_graph,
            actor_engine=self.actor_engine,
            cluster_engine=self.cluster_engine,
            fingerprint_engine=self.fingerprint_engine,
            lifecycle_engine=self.lifecycle_engine,
            recommendation_engine=self.recommendation_engine,
            workbench_engine=self.workbench_engine,
        )

        # Visualization
        self.viz_engine = ThreatVisualizationEngine()

        # Performance & Security
        self.performance_engine = ThreatPerformanceEngine(self.global_graph)
        self.security_engine = ThreatSecurityEngine(self.global_graph)

        # Reporting
        self.reporting_engine = ThreatReportingEngine(
            global_graph=self.global_graph,
            actor_engine=self.actor_engine,
            cluster_engine=self.cluster_engine,
            fingerprint_engine=self.fingerprint_engine,
            lifecycle_engine=self.lifecycle_engine,
            recommendation_engine=self.recommendation_engine,
        )

        logger.info("GlobalThreatIntelligenceService initialized")

    # ═════════════════════════════════════════════════════════════════
    #  CORE OPERATION: Ingest a scan
    # ═════════════════════════════════════════════════════════════════

    def ingest_scan(
        self,
        domain: str,
        collector_results: Dict[str, Any],
        verdict: str = "unknown",
        historical_scans: Optional[List[Any]] = None,
    ) -> Dict[str, Any]:
        """
        Ingest a scan into the Global Threat Intelligence Platform.

        This is the primary entry point. It runs all Phase 9 engines
        and returns a comprehensive analysis result.

        Args:
            domain: The domain being analyzed.
            collector_results: Collector outputs from the scan.
            verdict: The scan's verdict (legitimate, phishing, etc.).
            historical_scans: Optional list of all historical scans.

        Returns:
            Dict with all Phase 9 analysis results.
        """
        results: Dict[str, Any] = {
            "domain": domain,
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        }

        # 1. Generate infrastructure fingerprint
        fingerprint = self.fingerprint_engine.generate_fingerprint(domain, collector_results)
        results["fingerprint"] = {
            "id": fingerprint.id,
            "hash": fingerprint.fingerprint_hash,
            "reuse_count": fingerprint.reuse_count,
            "components": len(fingerprint.components),
        }

        # 2. Update global graph with entities
        self._update_global_graph(domain, collector_results, verdict)

        # 3. Threat actor analysis
        actor = self.actor_engine.ingest_scan(domain, collector_results)
        if actor:
            results["threat_actor"] = {
                "id": actor.id,
                "name": actor.name,
                "confidence": actor.confidence,
                "risk_rating": actor.risk_rating,
            }

        # Auto-load historical scans from Phase 8 service if available
        if not historical_scans and self.historical_service:
            try:
                historical_scans = self.historical_service.scan_store.get_scans_for_domain(
                    domain, limit=50
                )
            except Exception as e:
                logger.debug("Could not load historical scans: %s", e)

        # 4. Attack lifecycle
        lifecycle = self.lifecycle_engine.analyze_domain(
            domain, historical_scans or [], collector_results,
        )
        results["attack_lifecycle"] = {
            "current_stage": lifecycle.current_stage.value,
            "stage_count": lifecycle.stage_count,
            "duration_days": lifecycle.duration_days,
            "is_active": lifecycle.is_active,
        }

        # 5. TTP mapping
        ttps = self.ttp_engine.map_scan_to_ttps(collector_results, verdict)
        results["ttps"] = [t.to_dict() for t in ttps[:5]]

        # 6. Global correlation
        correlation = self.correlation_engine.correlate(
            domain, collector_results, historical_scans,
        )
        results["correlation"] = {
            "match_count": correlation.match_count,
            "new_insights": correlation.new_insights,
            "campaign_signals": correlation.campaign_signals,
        }

        # 7. Attack attribution
        attribution = self.attribution_engine.attribute_domain(domain, collector_results)
        results["attribution"] = {
            "likely_actor": attribution.likely_threat_actor,
            "confidence": attribution.confidence,
            "uncertainty": attribution.uncertainty,
            "evidence_count": len(attribution.supporting_evidence),
        }

        # 8. Recommendations
        context = {}
        if actor:
            context["threat_actor"] = actor.name
            context["attribution_confidence"] = attribution.confidence if attribution else 0
        if correlation.campaign_signals:
            context["matched_campaigns"] = correlation.campaign_signals

        recommendations = self.recommendation_engine.evaluate_domain(
            domain, collector_results, context,
        )
        results["recommendations"] = [
            {"action": r.action.value, "priority": r.priority.value, "reason": r.reason}
            for r in recommendations[:5]
        ]

        # 9. Security audit
        self.security_engine.log_audit(
            action="scan_ingested",
            entity_type="domain",
            entity_name=domain,
            details={"verdict": verdict, "fingerprint_matches": fingerprint.reuse_count},
            source="orchestrator",
        )

        # 10. Performance
        self.performance_engine.queue_correlation(domain)
        for entity in self.global_graph.get_all_entities():
            self.performance_engine.index_entity(entity.id, entity.entity_type.value, entity.name)

        logger.info(
            "Threat intelligence scan ingested: domain=%s fingerprint=%s actor=%s",
            domain, fingerprint.id, actor.name if actor else "none",
        )

        return results

    # ═════════════════════════════════════════════════════════════════
    #  INVESTIGATION API
    # ═════════════════════════════════════════════════════════════════

    def investigation_query(self, query: InvestigationQuery) -> InvestigationResult:
        """
        Run an investigation query against all context.
        Dispatches to the correct handler based on query_type.
        """
        dispatch = {
            "threat_actors": self.investigation_api.query_threat_actors,
            "campaigns": self.investigation_api.query_campaigns,
            "infrastructure": self.investigation_api.query_infrastructure,
            "fingerprints": self.investigation_api.query_fingerprints,
            "timeline": self.investigation_api.query_timeline,
            "relationships": self.investigation_api.query_relationships,
            "recommendations": self.investigation_api.query_recommendations,
        }
        handler = dispatch.get(query.query_type)
        if handler:
            return handler(query)
        return self.investigation_api.query_threat_actors(query)

    def query_threat_actors(self, query: InvestigationQuery) -> InvestigationResult:
        return self.investigation_api.query_threat_actors(query)

    def query_campaigns(self, query: InvestigationQuery) -> InvestigationResult:
        return self.investigation_api.query_campaigns(query)

    def query_infrastructure(self, query: InvestigationQuery) -> InvestigationResult:
        return self.investigation_api.query_infrastructure(query)

    def query_fingerprints(self, query: InvestigationQuery) -> InvestigationResult:
        return self.investigation_api.query_fingerprints(query)

    def query_timeline(self, query: InvestigationQuery) -> InvestigationResult:
        return self.investigation_api.query_timeline(query)

    def query_relationships(self, query: InvestigationQuery) -> InvestigationResult:
        return self.investigation_api.query_relationships(query)

    def query_recommendations(self, query: InvestigationQuery) -> InvestigationResult:
        return self.investigation_api.query_recommendations(query)

    def generate_analyst_report(self, domain: str) -> Optional[InvestigationReport]:
        return self.investigation_api.generate_analyst_report(domain)

    # ═════════════════════════════════════════════════════════════════
    #  VISUALIZATION
    # ═════════════════════════════════════════════════════════════════

    def get_threat_graph(self, center_entity_id: Optional[str] = None, depth: int = 2) -> Dict[str, Any]:
        return self.viz_engine.threat_graph_to_viz(self.global_graph, center_entity_id, depth).to_dict()

    def get_actor_network(self) -> Dict[str, Any]:
        actors = self.actor_engine.get_all_actors()
        return self.viz_engine.actor_network_to_viz(actors, self.global_graph).to_dict()

    def get_cluster_explorer(self) -> Dict[str, Any]:
        clusters = self.cluster_engine.get_all_clusters()
        return self.viz_engine.cluster_explorer_to_viz(clusters).to_dict()

    # ═════════════════════════════════════════════════════════════════
    #  ATTRIBUTION
    # ═════════════════════════════════════════════════════════════════

    def attribute_domain(self, domain: str, collector_results: Dict[str, Any]) -> AttributionResult:
        return self.attribution_engine.attribute_domain(domain, collector_results)

    def attribute_campaign(self, campaign_id: str, domains: List[str]) -> AttributionResult:
        return self.attribution_engine.attribute_campaign(campaign_id, domains)

    # ═════════════════════════════════════════════════════════════════
    #  TTP MAPPING
    # ═════════════════════════════════════════════════════════════════

    def get_ttps(self, collector_results: Dict[str, Any], verdict: str = "") -> List[Dict[str, Any]]:
        ttps = self.ttp_engine.map_scan_to_ttps(collector_results, verdict)
        return [t.to_dict() for t in ttps]

    def get_kill_chain(self, collector_results: Dict[str, Any], verdict: str = "") -> List[Dict[str, Any]]:
        ttps = self.ttp_engine.map_scan_to_ttps(collector_results, verdict)
        return self.ttp_engine.get_kill_chain_summary(ttps)

    # ═════════════════════════════════════════════════════════════════
    #  RECOMMENDATIONS
    # ═════════════════════════════════════════════════════════════════

    def get_recommendations(self, domain: str) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in self.recommendation_engine.get_recommendations(domain)]

    def get_high_priority_recommendations(self) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in self.recommendation_engine.get_high_priority_recommendations()]

    # ═════════════════════════════════════════════════════════════════
    #  REPORTING
    # ═════════════════════════════════════════════════════════════════

    def generate_threat_intel_report(self) -> Dict[str, Any]:
        return self.reporting_engine.generate_threat_intelligence_report().to_dict()

    def generate_executive_report(self) -> Dict[str, Any]:
        return self.reporting_engine.generate_executive_report().to_dict()

    def generate_soc_report(self, domain: str) -> Dict[str, Any]:
        return self.reporting_engine.generate_soc_report(domain).to_dict()

    def generate_campaign_report(self) -> Dict[str, Any]:
        return self.reporting_engine.generate_campaign_report().to_dict()

    def generate_actor_report(self) -> Dict[str, Any]:
        return self.reporting_engine.generate_threat_actor_report().to_dict()

    def generate_infrastructure_report(self) -> Dict[str, Any]:
        return self.reporting_engine.generate_infrastructure_report().to_dict()

    # ═════════════════════════════════════════════════════════════════
    #  SECURITY
    # ═════════════════════════════════════════════════════════════════

    def check_integrity(self) -> Dict[str, Any]:
        return self.security_engine.check_graph_integrity().to_dict()

    def get_audit_log(self, limit: int = 100, action: Optional[str] = None) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self.security_engine.get_audit_log(limit, action)]

    def get_security_report(self) -> Dict[str, Any]:
        return self.security_engine.get_security_report()

    # ═════════════════════════════════════════════════════════════════
    #  PERFORMANCE
    # ═════════════════════════════════════════════════════════════════

    def get_performance_stats(self) -> Dict[str, Any]:
        return self.performance_engine.get_performance_stats()

    def run_maintenance(self) -> Dict[str, Any]:
        return self.performance_engine.run_maintenance()

    # ═════════════════════════════════════════════════════════════════
    #  STATS
    # ═════════════════════════════════════════════════════════════════

    def get_stats(self) -> Dict[str, Any]:
        return {
            "entities": self.global_graph.size(),
            "relations": self.global_graph.relation_count(),
            "entity_type_counts": self.global_graph.get_type_counts(),
            "threat_actors": len(self.actor_engine.get_all_actors()),
            "fingerprints": self.fingerprint_engine.get_fingerprint_count(),
            "clusters": len(self.cluster_engine.get_all_clusters()),
            "correlations_performed": self.performance_engine.get_performance_stats().get("total_correlations", 0),
            "audit_entries": len(self.security_engine.get_audit_log()),
        }

    # ═════════════════════════════════════════════════════════════════
    #  INTERNAL
    # ═════════════════════════════════════════════════════════════════

    def _update_global_graph(
        self, domain: str, collector: Dict[str, Any], verdict: str,
    ) -> None:
        """Update the global intelligence graph with entities from a scan."""
        domain_entity = self.global_graph.add_entity(
            GlobalEntityType.DOMAIN, domain,
            label=domain,
            source="scan",
            risk_score=0.8 if verdict == "phishing" else 0.2,
        )

        # IP addresses
        ip_info = collector.get("ip_information", {})
        for ip in ip_info.get("ipv4", []):
            ip_entity = self.global_graph.add_entity(
                GlobalEntityType.IPV4, str(ip), source="dns",
            )
            self.global_graph.add_relation(
                domain_entity.id, ip_entity.id,
                GlobalRelationType.RESOLVES_TO,
                source="dns",
            )

        for ip in ip_info.get("ipv6", []):
            ip_entity = self.global_graph.add_entity(
                GlobalEntityType.IPV6, str(ip), source="dns",
            )
            self.global_graph.add_relation(
                domain_entity.id, ip_entity.id,
                GlobalRelationType.RESOLVES_TO,
                source="dns",
            )

        # Registrar
        whois = collector.get("whois", {})
        if whois.get("registrar"):
            reg_entity = self.global_graph.add_entity(
                GlobalEntityType.REGISTRAR, str(whois["registrar"]),
                source="whois",
            )
            self.global_graph.add_relation(
                domain_entity.id, reg_entity.id,
                GlobalRelationType.REGISTERED_BY,
                source="whois",
            )

        # Certificate
        ssl = collector.get("ssl_certificate", {})
        if ssl.get("certificate_issuer"):
            cert_entity = self.global_graph.add_entity(
                GlobalEntityType.CERTIFICATE, str(ssl["certificate_issuer"]),
                source="ssl",
            )
            self.global_graph.add_relation(
                domain_entity.id, cert_entity.id,
                GlobalRelationType.USES,
                source="ssl",
            )

        # ASN
        geo = collector.get("geographic_location", {})
        if geo.get("asn"):
            asn_entity = self.global_graph.add_entity(
                GlobalEntityType.ASN, str(geo["asn"]),
                source="geoip",
            )
            self.global_graph.add_relation(
                domain_entity.id, asn_entity.id,
                GlobalRelationType.HOSTS,
                source="geoip",
            )

        # Hosting provider
        hosting = collector.get("hosting_intelligence", {})
        if isinstance(hosting, dict) and hosting.get("hosting_provider"):
            host_entity = self.global_graph.add_entity(
                GlobalEntityType.HOSTING_PROVIDER, str(hosting["hosting_provider"]),
                source="hosting",
            )
            self.global_graph.add_relation(
                domain_entity.id, host_entity.id,
                GlobalRelationType.HOSTS,
                source="hosting",
            )

        # Country
        if geo.get("country"):
            country_entity = self.global_graph.add_entity(
                GlobalEntityType.COUNTRY, str(geo["country"]),
                source="geoip",
            )
            self.global_graph.add_relation(
                domain_entity.id, country_entity.id,
                GlobalRelationType.SERVED_BY,
                source="geoip",
            )

        # Technology
        tech = collector.get("technology_detection", {})
        if isinstance(tech, dict):
            for t in tech.get("technologies", []):
                tech_entity = self.global_graph.add_entity(
                    GlobalEntityType.TECHNOLOGY, str(t),
                    source="technology", confidence=0.6,
                )
                self.global_graph.add_relation(
                    domain_entity.id, tech_entity.id,
                    GlobalRelationType.USES,
                    source="technology",
                )

        # Email contact
        business = collector.get("business_analysis", {})
        if isinstance(business, dict) and business.get("email"):
            email_entity = self.global_graph.add_entity(
                GlobalEntityType.EMAIL, str(business["email"]),
                source="business", confidence=0.7,
            )
            self.global_graph.add_relation(
                domain_entity.id, email_entity.id,
                GlobalRelationType.BELONGS_TO,
                source="business",
            )

        # Name servers
        dns_data = collector.get("dns_records", {})
        for ns in dns_data.get("ns", []):
            ns_entity = self.global_graph.add_entity(
                GlobalEntityType.NAME_SERVER, str(ns),
                source="dns", confidence=0.7,
            )
            self.global_graph.add_relation(
                domain_entity.id, ns_entity.id,
                GlobalRelationType.USES,
                source="dns",
            )

        # Brand impersonation
        brand = collector.get("brand_detection", {})
        if isinstance(brand, dict) and brand.get("impersonation_detected"):
            target = brand.get("target_brand", "unknown")
            brand_entity = self.global_graph.add_entity(
                GlobalEntityType.ORGANIZATION, str(target),
                properties={"impersonated": True},
                source="brand_detection",
            )
            self.global_graph.add_relation(
                domain_entity.id, brand_entity.id,
                GlobalRelationType.IMPERSONATES,
                source="brand_detection",
                confidence=0.85,
            )

        # Blacklist indicators
        ti = collector.get("threat_intel", {})
        if ti.get("virustotal_malicious", 0) > 0:
            blacklist_entity = self.global_graph.add_entity(
                GlobalEntityType.BLACKLIST, "VirusTotal",
                source="threat_intel",
            )
            self.global_graph.add_relation(
                domain_entity.id, blacklist_entity.id,
                GlobalRelationType.ASSOCIATED_WITH,
                source="threat_intel",
            )
        if ti.get("gsb_unsafe"):
            gsb_entity = self.global_graph.add_entity(
                GlobalEntityType.BLACKLIST, "GoogleSafeBrowsing",
                source="threat_intel",
            )
            self.global_graph.add_relation(
                domain_entity.id, gsb_entity.id,
                GlobalRelationType.ASSOCIATED_WITH,
                source="threat_intel",
            )

        self.performance_engine.index_entity(
            domain_entity.id, domain_entity.entity_type.value, domain_entity.name
        )
