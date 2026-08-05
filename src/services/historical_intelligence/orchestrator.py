"""
PhishGuard AI – Historical Intelligence Orchestrator
======================================================
Main service that ties together all Phase 8 components.

Consumes output from:
  - Evidence Engine
  - Trust Engine
  - Intelligence Fusion Engine

Without modifying them. Historical Intelligence is an additional
reasoning layer that runs after scans complete.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from src.database.database import SessionLocal
from src.database.models import Analysis

from src.services.historical_intelligence.historical_db import (
    HistoricalScanStore,
    ScanRecord,
    ScanDiff,
)
from src.services.historical_intelligence.knowledge_graph import (
    KnowledgeGraphEngine,
    KnowledgeEntity,
    KnowledgeRelation,
    EntityType,
    RelationType,
)
from src.services.historical_intelligence.temporal_graph import (
    TemporalGraphEngine,
    TemporalEntity,
)
from src.services.historical_intelligence.change_detection import (
    ChangeDetectionEngine,
    ChangeEvent,
    ChangeType,
    ChangeSeverity,
)
from src.services.historical_intelligence.reputation_evolution import (
    ReputationEvolutionEngine,
    ReputationSnapshot,
)
from src.services.historical_intelligence.infrastructure_correlation import (
    InfrastructureCorrelationEngine,
    InfrastructureSignal,
    InfrastructureCluster,
)
from src.services.historical_intelligence.campaign_detection import (
    CampaignDetectionEngine,
    CampaignCluster,
)
from src.services.historical_intelligence.temporal_reasoning import (
    TemporalReasoningEngine,
    TemporalExplanation,
)
from src.services.historical_intelligence.historical_explainability import (
    HistoricalExplainabilityEngine,
    TrustChangeExplanation,
    BeforeAfterComparison,
)
from src.services.historical_intelligence.timeline_api import (
    TimelineService,
    TimelineEntry,
    TrustHistoryPoint,
    EvidenceHistoryPoint,
)
from src.services.historical_intelligence.visualization_support import (
    VisualizationSupportEngine,
    KnowledgeGraphViz,
    TimelineViz,
    CampaignGraphViz,
    InfrastructureGraphViz,
    TrustChartViz,
)
from src.services.historical_intelligence.historical_search import (
    HistoricalSearchEngine,
    SearchResult,
    SearchFilter,
    SearchQuery,
)
from src.services.historical_intelligence.predictive_analytics import (
    PredictiveAnalyticsEngine,
    TrendForecast,
    ProbabilityEstimate,
)
from src.services.historical_intelligence.performance import (
    HistoricalPerformanceEngine,
    CacheManager,
)
from src.services.historical_intelligence.reporting import (
    HistoricalReportingEngine,
    HistoricalReport,
    TimelineReport,
    InfrastructureReport,
    CampaignReport,
    TrustEvolutionReport,
    KnowledgeGraphSummary,
    ChangeSummary,
    RiskEvolutionReport,
)

logger = logging.getLogger(__name__)


class HistoricalIntelligenceService:
    """
    Main orchestrator for all Historical Intelligence (Phase 8) components.

    This service is the primary entry point. It:
    1. Stores every scan as an immutable record
    2. Updates the Knowledge Graph with extracted entities
    3. Detects changes between consecutive scans
    4. Computes reputation evolution
    5. Correlates infrastructure across domains
    6. Detects campaigns
    7. Generates temporal explanations
    8. Provides historical explainability
    9. Answers timeline queries
    10. Generates visualization structures
    11. Powers historical search
    12. Runs predictive analytics
    13. Generates reports

    All methods are additive — they consume but do not modify
    the output of the Evidence Engine, Trust Engine, and Fusion Engine.
    """

    def __init__(
        self,
        db: Optional[Session] = None,
        rebuild_graph: bool = True,
    ) -> None:
        self.db = db or SessionLocal()

        # Component stores
        self.scan_store = HistoricalScanStore(self.db)

        # Graph engines
        self.knowledge_graph = KnowledgeGraphEngine()
        self.temporal_graph = TemporalGraphEngine(self.knowledge_graph)

        # Analysis engines
        self.change_detector = ChangeDetectionEngine()
        self.reputation_engine = ReputationEvolutionEngine(self.scan_store)
        self.infrastructure_engine = InfrastructureCorrelationEngine(self.knowledge_graph)
        self.campaign_detector = CampaignDetectionEngine(self.infrastructure_engine)
        self.temporal_reasoner = TemporalReasoningEngine(self.scan_store)
        self.explainability_engine = HistoricalExplainabilityEngine(
            self.scan_store, self.change_detector,
        )

        # API services
        self.timeline_service = TimelineService(self.scan_store, self.change_detector)

        # Search & Analytics
        self.search_engine = HistoricalSearchEngine(self.scan_store)
        self.predictive_engine = PredictiveAnalyticsEngine(self.scan_store)

        # Performance & Reporting
        self.performance_engine = HistoricalPerformanceEngine(self.scan_store)
        self.reporting_engine = HistoricalReportingEngine(
            self.scan_store, self.reputation_engine, self.change_detector,
        )

        # Visualization
        self.viz_engine = VisualizationSupportEngine()

        # Caches
        self._infrastructure_cache: Dict[str, List[InfrastructureSignal]] = {}

        # Rebuild knowledge graph from existing historical data on startup
        if rebuild_graph:
            self._rebuild_knowledge_graph()

    # ═════════════════════════════════════════════════════════════════
    #  CORE OPERATION: Record a scan
    # ═════════════════════════════════════════════════════════════════

    def record_scan(
        self,
        domain: str,
        url: str,
        trust_score: float,
        confidence: float,
        final_verdict: str,
        risk_score: float,
        collector_results: Optional[Dict[str, Any]] = None,
        evidence_graph: Optional[Dict[str, Any]] = None,
        reasoning_graph: Optional[Dict[str, Any]] = None,
        contradictions: Optional[List[Dict[str, Any]]] = None,
        risk_factors: Optional[List[Dict[str, Any]]] = None,
        positive_signals: Optional[List[Dict[str, Any]]] = None,
        negative_signals: Optional[List[Dict[str, Any]]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        processing_time_ms: float = 0.0,
    ) -> ScanRecord:
        """
        Record a scan into the historical database and update
        all derived intelligence (knowledge graph, temporal graph, etc.).

        This is the primary method to call after a scan completes.
        It does NOT modify the scan pipeline — it only reads its output.

        Args:
            domain: The domain being scanned.
            url: The full URL.
            trust_score: Overall trust score (0-100).
            confidence: Confidence in the assessment (0-1).
            final_verdict: The final verdict (legitimate, phishing, suspicious).
            risk_score: Overall risk score (0-100).
            collector_results: Raw collector outputs.
            evidence_graph: Serialized evidence graph dict.
            reasoning_graph: Serialized reasoning graph dict.
            contradictions: List of contradictions found.
            risk_factors: List of risk factors identified.
            positive_signals: List of positive signals.
            negative_signals: List of negative signals.
            metadata: Additional metadata.

        Returns:
            The immutable ScanRecord that was persisted.
        """
        now = datetime.now(timezone.utc)

        # Step 1: Save the scan permanently
        scan = self.scan_store.save_scan(
            domain=domain,
            url=url,
            trust_score=trust_score,
            confidence=confidence,
            final_verdict=final_verdict,
            risk_score=risk_score,
            collector_results=collector_results,
            evidence_graph=evidence_graph,
            reasoning_graph=reasoning_graph,
            contradictions=contradictions,
            risk_factors=risk_factors,
            positive_signals=positive_signals,
            negative_signals=negative_signals,
            metadata=metadata,
            processing_time_ms=processing_time_ms,
        )

        # Step 2: Extract entities into Knowledge Graph
        self._extract_entities(scan, collector_results or {})

        # Step 3: Update Temporal Graph
        self._update_temporal_graph(scan)

        # Step 4: Extract infrastructure signals
        signals = self.infrastructure_engine.correlate_domain_intelligence(
            domain, collector_results or {}
        )
        self._infrastructure_cache[domain] = signals

        # Step 5: Detect changes from previous scan (if available)
        changes = self._detect_and_index_changes(scan)

        # Step 6: Warm performance cache
        self.performance_engine.warm_domain_cache(domain)

        logger.info(
            "Historical scan recorded: domain=%s id=%s trust=%.1f verdict=%s",
            domain, scan.id, trust_score, final_verdict,
        )

        return scan

    def record_scan_from_analysis(
        self,
        analysis: Analysis,
        analysis_result: Dict[str, Any],
    ) -> ScanRecord:
        """
        Record a scan using an existing Analysis model and its result dict.

        This integrates with the existing AnalysisService pipeline
        without modifying it.
        """
        from urllib.parse import urlparse
        parsed = urlparse(analysis.url)
        domain = parsed.hostname or analysis.url

        trust_score = analysis_result.get("trust_score", 50)
        if isinstance(trust_score, dict):
            trust_score = trust_score.get("score", 50)

        confidence = analysis_result.get("confidence_score", analysis.confidence_score)
        if confidence > 1.0:
            confidence = confidence / 100.0

        risk_score = analysis_result.get("risk_score", analysis.risk_score)
        if isinstance(risk_score, dict):
            risk_score = risk_score.get("score", risk_score)

        evidence_graph = analysis_result.get("evidence_graph", {})
        contradictions = analysis_result.get("contradictions", [])
        risk_factors = analysis_result.get("risk_analysis", {}).get("risks", [])
        trust_reasoning = analysis_result.get("trust_reasoning", {})
        positive_signals = [s for s in trust_reasoning.get("signals", []) if s.get("type") == "positive"]
        negative_signals = [s for s in trust_reasoning.get("signals", []) if s.get("type") == "negative"]

        # Extract collector results from website intelligence
        collector_results = {}
        for key in ("website_information", "ip_information", "geographic_location",
                     "whois", "ssl_certificate", "dns_records", "http_response",
                     "threat_intel", "security_analysis", "technology_detection",
                     "hosting_intelligence"):
            val = analysis_result.get(key)
            if val:
                collector_results[key] = val

        return self.record_scan(
            domain=domain,
            url=analysis.url,
            trust_score=float(trust_score),
            confidence=float(confidence),
            final_verdict=analysis.final_verdict,
            risk_score=float(risk_score),
            collector_results=collector_results,
            evidence_graph=evidence_graph,
            contradictions=contradictions,
            risk_factors=risk_factors,
            positive_signals=positive_signals,
            negative_signals=negative_signals,
            metadata={"analysis_id": analysis.id},
            processing_time_ms=analysis.processing_time_ms,
        )

    # ═════════════════════════════════════════════════════════════════
    #  KNOWLEDGE GRAPH OPERATIONS
    # ═════════════════════════════════════════════════════════════════

    def get_knowledge_graph(self) -> KnowledgeGraphEngine:
        """Get the current knowledge graph."""
        return self.knowledge_graph

    def get_knowledge_graph_viz(self) -> KnowledgeGraphViz:
        """Get frontend-ready knowledge graph visualization."""
        return self.viz_engine.knowledge_graph_to_viz(self.knowledge_graph)

    def get_domain_infrastructure_graph(
        self,
        domain: str,
    ) -> Dict[str, Any]:
        """Get infrastructure graph for a domain."""
        infra = self.knowledge_graph.get_domain_infrastructure(domain)

        clusters = []
        if domain in self._infrastructure_cache:
            signals = self._infrastructure_cache[domain]
            cluster_result = self.infrastructure_engine.find_domains_sharing_infrastructure(
                domain, self._infrastructure_cache
            )
            clusters = cluster_result

        return self.viz_engine.infrastructure_graph_to_viz(
            self.knowledge_graph, clusters
        ).to_dict()

    # ═════════════════════════════════════════════════════════════════
    #  CHANGE DETECTION
    # ═════════════════════════════════════════════════════════════════

    def get_changes_between_scans(
        self,
        scan_a_id: str,
        scan_b_id: str,
    ) -> List[ChangeEvent]:
        """Get changes between two specific scans."""
        return self.detect_changes_for_domain(
            self.scan_store.get_scan(scan_a_id),
            self.scan_store.get_scan(scan_b_id),
        )

    def detect_changes_for_domain(
        self,
        previous: Optional[ScanRecord],
        current: Optional[ScanRecord],
    ) -> List[ChangeEvent]:
        """Detect changes between two scans."""
        if not previous or not current or previous.domain != current.domain:
            return []
        return self.change_detector.detect_changes(previous, current)

    # ═════════════════════════════════════════════════════════════════
    #  REPUTATION EVOLUTION
    # ═════════════════════════════════════════════════════════════════

    def get_reputation_evolution(
        self,
        domain: str,
    ) -> ReputationSnapshot:
        """Get reputation evolution for a domain."""
        return self.reputation_engine.analyze_domain_reputation(domain)

    # ═════════════════════════════════════════════════════════════════
    #  CAMPAIGN DETECTION
    # ═════════════════════════════════════════════════════════════════

    def detect_campaigns(self) -> List[CampaignCluster]:
        """Detect campaigns across all domains."""
        if not self._infrastructure_cache:
            return []
        return self.campaign_detector.detect_campaigns(
            self._infrastructure_cache,
            self._get_domain_collectors(),
        )

    def get_campaigns_for_domain(self, domain: str) -> List[CampaignCluster]:
        """Get campaigns involving a specific domain."""
        return self.campaign_detector.get_campaigns_for_domain(domain)

    def get_campaign_graph_viz(self) -> CampaignGraphViz:
        """Get frontend-ready campaign graph visualization."""
        campaigns = self.detect_campaigns()
        return self.viz_engine.campaigns_to_viz(campaigns)

    # ═════════════════════════════════════════════════════════════════
    #  TEMPORAL REASONING
    # ═════════════════════════════════════════════════════════════════

    def get_temporal_reasoning(
        self,
        domain: str,
    ) -> List[TemporalExplanation]:
        """Get temporal explanations for a domain."""
        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        return self.temporal_reasoner.reason_about_domain(domain, scans)

    # ═════════════════════════════════════════════════════════════════
    #  HISTORICAL EXPLAINABILITY
    # ═════════════════════════════════════════════════════════════════

    def explain_trust_change(
        self,
        scan_a_id: str,
        scan_b_id: str,
    ) -> Optional[TrustChangeExplanation]:
        """Explain why trust changed between two scans."""
        return self.explainability_engine.compare_scans(scan_a_id, scan_b_id)

    def get_before_after_sequences(
        self,
        domain: str,
        max_pairs: int = 5,
    ) -> List[BeforeAfterComparison]:
        """Get before/after comparisons for consecutive scans."""
        return self.explainability_engine.get_before_after_sequences(domain, max_pairs)

    # ═════════════════════════════════════════════════════════════════
    #  TIMELINE API
    # ═════════════════════════════════════════════════════════════════

    def get_timeline(self, domain: str) -> List[Dict[str, Any]]:
        """Get timeline entries for a domain."""
        entries = self.timeline_service.get_timeline(domain)
        return [e.to_dict() for e in entries]

    def get_trust_history(
        self,
        domain: str,
    ) -> List[Dict[str, Any]]:
        """Get trust history chart data."""
        points = self.timeline_service.get_trust_history(domain)
        return [p.to_dict() for p in points]

    def get_trust_history_chart(self, domain: str) -> Dict[str, Any]:
        """Get frontend-ready trust history chart."""
        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        return self.viz_engine.trust_history_to_chart(scans).to_dict()

    def get_evidence_history(
        self,
        domain: str,
    ) -> List[Dict[str, Any]]:
        """Get evidence history for a domain."""
        points = self.timeline_service.get_evidence_history(domain)
        return [p.to_dict() for p in points]

    def get_infrastructure_history(
        self,
        domain: str,
    ) -> Dict[str, Any]:
        """Get infrastructure history for a domain."""
        return self.timeline_service.get_infrastructure_history(domain)

    def get_domain_summary(self, domain: str) -> Dict[str, Any]:
        """Get consolidated domain summary."""
        return self.timeline_service.get_domain_summary(domain)

    # ═════════════════════════════════════════════════════════════════
    #  HISTORICAL SEARCH
    # ═════════════════════════════════════════════════════════════════

    def search(
        self,
        query: str,
        filters: Optional[SearchFilter] = None,
    ) -> List[Dict[str, Any]]:
        """Search historical scans."""
        results = self.search_engine.search(query, filters)
        return [r.to_dict() for r in results]

    def search_domain(
        self,
        domain: str,
    ) -> List[Dict[str, Any]]:
        """Search for a domain's scans."""
        results = self.search_engine.search_domain(domain)
        return [r.to_dict() for r in results]

    # ═════════════════════════════════════════════════════════════════
    #  PREDICTIVE ANALYTICS
    # ═════════════════════════════════════════════════════════════════

    def get_forecast(self, domain: str) -> TrendForecast:
        """Get forecast for a domain."""
        return self.predictive_engine.forecast_domain(domain)

    def get_probability_estimates(
        self,
        domain: str,
    ) -> List[Dict[str, Any]]:
        """Get probability estimates for a domain."""
        estimates = self.predictive_engine.estimate_probabilities(domain)
        return [e.to_dict() for e in estimates]

    # ═════════════════════════════════════════════════════════════════
    #  REPORTS
    # ═════════════════════════════════════════════════════════════════

    def generate_historical_report(self, domain: str) -> Dict[str, Any]:
        """Generate a comprehensive historical report."""
        report = self.reporting_engine.generate_historical_report(domain)
        return report.to_dict()

    def generate_timeline_report(self, domain: str) -> Dict[str, Any]:
        """Generate a timeline report."""
        report = self.reporting_engine.generate_timeline_report(domain)
        return report.to_dict()

    def generate_infrastructure_report(self, domain: str) -> Dict[str, Any]:
        """Generate an infrastructure report."""
        report = self.reporting_engine.generate_infrastructure_report(domain)
        return report.to_dict()

    def generate_campaign_report(self) -> Dict[str, Any]:
        """Generate a campaign report."""
        campaigns = self.detect_campaigns()
        report = self.reporting_engine.generate_campaign_report(campaigns)
        return report.to_dict()

    def generate_trust_evolution_report(self, domain: str) -> Dict[str, Any]:
        """Generate a trust evolution report."""
        report = self.reporting_engine.generate_trust_evolution_report(domain)
        return report.to_dict()

    def generate_risk_evolution_report(self, domain: str) -> Dict[str, Any]:
        """Generate a risk evolution report."""
        report = self.reporting_engine.generate_risk_evolution_report(domain)
        return report.to_dict()

    def generate_knowledge_graph_summary(self) -> Dict[str, Any]:
        """Generate knowledge graph summary."""
        report = self.reporting_engine.generate_knowledge_graph_summary(self.knowledge_graph)
        return report.to_dict()

    def generate_change_summary(
        self,
        changes: List[ChangeEvent],
    ) -> Dict[str, Any]:
        """Generate change summary."""
        report = self.reporting_engine.generate_change_summary(changes)
        return report.to_dict()

    # ═════════════════════════════════════════════════════════════════
    #  PERFORMANCE
    # ═════════════════════════════════════════════════════════════════

    def get_performance_report(self) -> Dict[str, Any]:
        """Get performance optimization report."""
        return self.performance_engine.get_optimization_report()

    def run_maintenance(self) -> Dict[str, Any]:
        """Run background maintenance."""
        return self.performance_engine.run_maintenance()

    # ═════════════════════════════════════════════════════════════════
    #  INTERNAL
    # ═════════════════════════════════════════════════════════════════

    def _extract_entities(
        self,
        scan: ScanRecord,
        collector_results: Dict[str, Any],
    ) -> None:
        """Extract entities from collector results into the knowledge graph."""
        if not collector_results:
            return

        domain_entity = self.knowledge_graph.add_entity(
            EntityType.DOMAIN, scan.domain,
            label=scan.domain,
            source="scan",
            confidence=scan.confidence,
        )

        # IP addresses
        ip_info = collector_results.get("ip_information", {})
        for ip in ip_info.get("ipv4", []) + ip_info.get("ipv6", []):
            ip_entity = self.knowledge_graph.add_entity(
                EntityType.IP_ADDRESS, str(ip),
                source="dns",
            )
            self.knowledge_graph.add_relation(
                domain_entity.id, ip_entity.id,
                RelationType.RESOLVES_TO,
                confidence=0.9,
            )

        # WHOIS entities
        whois = collector_results.get("whois", {})
        if whois.get("registrar"):
            reg_entity = self.knowledge_graph.add_entity(
                EntityType.REGISTRAR, str(whois["registrar"]),
                source="whois",
            )
            self.knowledge_graph.add_relation(
                domain_entity.id, reg_entity.id,
                RelationType.REGISTERED_BY,
                confidence=0.9,
            )

        # SSL Certificate
        ssl = collector_results.get("ssl_certificate", {})
        if ssl.get("certificate_issuer"):
            cert_entity = self.knowledge_graph.add_entity(
                EntityType.CERTIFICATE, str(ssl["certificate_issuer"]),
                properties={
                    "valid_from": ssl.get("valid_from"),
                    "valid_until": ssl.get("valid_until"),
                    "days_remaining": ssl.get("days_remaining"),
                },
                source="ssl",
            )
            self.knowledge_graph.add_relation(
                domain_entity.id, cert_entity.id,
                RelationType.USES,
                confidence=0.9,
            )

        if ssl.get("subject_organization"):
            org_entity = self.knowledge_graph.add_entity(
                EntityType.ORGANIZATION, str(ssl["subject_organization"]),
                source="ssl",
            )
            self.knowledge_graph.add_relation(
                domain_entity.id, org_entity.id,
                RelationType.BELONGS_TO,
                confidence=0.7,
            )

        # Geographic / ASN
        geo = collector_results.get("geographic_location", {})
        if geo.get("country"):
            country_entity = self.knowledge_graph.add_entity(
                EntityType.COUNTRY, str(geo["country"]),
                source="geoip",
            )
            self.knowledge_graph.add_relation(
                domain_entity.id, country_entity.id,
                RelationType.SERVED_BY,
                confidence=0.6,
            )

        if geo.get("asn"):
            asn_entity = self.knowledge_graph.add_entity(
                EntityType.ASN, str(geo["asn"]),
                source="geoip",
            )
            self.knowledge_graph.add_relation(
                domain_entity.id, asn_entity.id,
                RelationType.HOSTS,
                confidence=0.7,
            )

        # Hosting provider
        hosting = collector_results.get("hosting_intelligence", {})
        if isinstance(hosting, dict):
            provider = hosting.get("hosting_provider", "")
            if provider:
                host_entity = self.knowledge_graph.add_entity(
                    EntityType.HOSTING_PROVIDER, str(provider),
                    source="hosting",
                )
                self.knowledge_graph.add_relation(
                    domain_entity.id, host_entity.id,
                    RelationType.HOSTS,
                    confidence=0.8,
                )

        # Technologies
        tech = collector_results.get("technology_detection", {})
        if isinstance(tech, dict):
            for t in tech.get("technologies", []):
                tech_entity = self.knowledge_graph.add_entity(
                    EntityType.TECHNOLOGY, str(t),
                    source="technology",
                    confidence=0.6,
                )
                self.knowledge_graph.add_relation(
                    domain_entity.id, tech_entity.id,
                    RelationType.USES,
                    confidence=0.6,
                )

    def _update_temporal_graph(self, scan: ScanRecord) -> None:
        """Update temporal graph with scan data."""
        for entity in self.knowledge_graph.get_all_entities():
            self.temporal_graph.observe_entity(
                entity, timestamp=scan.scan_timestamp
            )

    def _detect_and_index_changes(self, scan: ScanRecord) -> List[ChangeEvent]:
        """Detect changes and return them."""
        previous = self.scan_store.get_previous_scan(scan.id)
        if not previous:
            return []

        return self.change_detector.detect_changes(previous, scan)

    def _rebuild_knowledge_graph(self) -> None:
        """Rebuild the knowledge graph from stored historical scans.
        
        Called on startup to re-populate the graph from persistent storage.
        """
        try:
            scans = self.scan_store.get_all_scans(limit=5000)
            for scan in scans:
                self._extract_entities(scan, scan.collector_results)
                signals = self.infrastructure_engine.correlate_domain_intelligence(
                    scan.domain, scan.collector_results
                )
                if signals:
                    self._infrastructure_cache[scan.domain] = signals
            if scans:
                logger.info(
                    "Rebuilt knowledge graph from %d historical scans (%d entities, %d relations)",
                    len(scans),
                    self.knowledge_graph.size(),
                    len(self.knowledge_graph.get_all_relations()),
                )
        except Exception as e:
            logger.warning("Failed to rebuild knowledge graph from history: %s", e)

    def _get_domain_collectors(self) -> Dict[str, Dict[str, Any]]:
        """Get collector results for all domains in the cache."""
        collectors: Dict[str, Dict[str, Any]] = {}
        for domain in self._infrastructure_cache:
            latest = self.scan_store.get_latest_scan_for_domain(domain)
            if latest:
                collectors[domain] = latest.collector_results
        return collectors

    def close(self) -> None:
        """Close database session."""
        self.scan_store.close()
        self.db.close()
