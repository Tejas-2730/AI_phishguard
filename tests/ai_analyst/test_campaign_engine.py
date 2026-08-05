"""Tests for AI Threat Campaign & Correlation Engine (Phase 14)."""

from __future__ import annotations

import pytest
from typing import Any, Dict, List

from src.services.enterprise_soc.agent.campaign.campaign_models import (
    ThreatCampaign,
    CampaignIncident,
    CampaignStatus,
    CorrelationMethod,
    InfrastructureCluster,
    ClusterScore,
    ThreatActorAttribution,
    AttributionConfidence,
    CampaignRisk,
    CampaignTimelineEvent,
    CampaignHuntSuggestion,
)
from src.services.enterprise_soc.agent.campaign.ioc_correlation import (
    CampaignIOCCorrelation,
)
from src.services.enterprise_soc.agent.campaign.infrastructure_clustering import (
    InfrastructureClusteringEngine,
)
from src.services.enterprise_soc.agent.campaign.victim_correlation import (
    VictimCorrelationEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_classifier import (
    CampaignClassifier,
)
from src.services.enterprise_soc.agent.campaign.actor_attribution import (
    ActorAttributionEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_risk import (
    CampaignRiskEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_memory import (
    CampaignMemory,
)
from src.services.enterprise_soc.agent.campaign.campaign_builder import (
    CampaignBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_engine import (
    CampaignEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_graph import (
    CampaignGraphBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_timeline import (
    CampaignTimelineBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_report_generator import (
    CampaignReportGenerator,
)
from src.services.enterprise_soc.agent.campaign.campaign_learning import (
    CampaignLearningEngine,
)


# ══════════════════════════════════════════════════════════════════
#  MOCK REPORT FIXTURES
# ══════════════════════════════════════════════════════════════════


@pytest.fixture
def mock_report_phishing() -> Any:
    """Create a mock analyst report for phishing incident."""
    class MockBlastRadius:
        affected_domains = ["evil-phish.com"]
        affected_identities = ["user@corp.com"]
        affected_endpoints = ["DESKTOP-001"]
        affected_servers = ["web-01"]
        business_units = ["Engineering"]
        affected_cloud_resources = []
        exposure_score = 60.0
        total_affected = 3
        data_classes_compromised = ["Credentials"]
        regulatory_exposure = ["GDPR"]
        reasoning = "Phishing attack"

    class MockDiamondInfra:
        domains = ["evil-phish.com"]
        ips = ["203.0.113.1"]
        asns = ["AS12345"]



    class MockAttackChain:
        stages = []
        initial_access_vector = "Phishing email with malicious link"
        primary_technique = "Phishing"
        attacker_goal = "Credential theft"
        overall_confidence = 0.85
        diamond_model = {
            "infrastructure": {
                "domains": ["evil-phish.com"],
                "ips": ["203.0.113.1"],
                "asns": ["AS12345"],
            }
        }

    class MockReport:
        report_id = "report-001"
        investigation_id = "inv-001"
        incident_id = "inc-001"
        event_id = "evt-001"
        risk_score = 85.0
        risk_level = "high"
        overall_confidence = 0.85
        root_cause_summary = "Phishing Campaign"
        executive_summary = "Phishing incident with credential theft"
        analyst_notes = "Analyst notes"
        created_at = "2026-07-30T10:00:00"
        attack_chain = MockAttackChain()
        blast_radius = MockBlastRadius()
        business_impact = None
        hypotheses = []
        recommendations = []
        narrative = None
        confidence_report = None
        llm_used = False
        processing_time_ms = 100
        hypothesis = None

        def to_dict(self):
            return {
                "report_id": self.report_id,
                "investigation_id": self.investigation_id,
                "risk_score": self.risk_score,
            }

    return MockReport()


@pytest.fixture
def mock_report_malware() -> Any:
    """Create a mock analyst report for malware incident."""
    class MockBlastRadius:
        affected_domains = ["evil-phish.com"]
        affected_identities = ["admin@corp.com"]
        affected_endpoints = ["SERVER-002"]
        affected_servers = ["db-01"]
        business_units = ["IT"]
        affected_cloud_resources = []
        exposure_score = 75.0
        total_affected = 4
        data_classes_compromised = ["System logs"]
        regulatory_exposure = ["GDPR"]
        reasoning = "Malware infection"

    class MockAttackChain:
        stages = []
        initial_access_vector = "Malicious download"
        primary_technique = "PowerShell"
        attacker_goal = "Malware execution"
        overall_confidence = 0.8
        diamond_model = {
            "infrastructure": {
                "domains": ["evil-phish.com"],
                "ips": ["203.0.113.1"],
                "asns": ["AS12345"],
            }
        }

    class MockReport:
        report_id = "report-002"
        investigation_id = "inv-002"
        incident_id = "inc-002"
        event_id = "evt-002"
        risk_score = 80.0
        risk_level = "high"
        overall_confidence = 0.8
        root_cause_summary = "Malware Infrastructure"
        executive_summary = "Malware infection detected"
        analyst_notes = "Malware notes"
        created_at = "2026-07-30T12:00:00"
        attack_chain = MockAttackChain()
        blast_radius = MockBlastRadius()
        business_impact = None
        hypotheses = []
        recommendations = []
        narrative = None
        confidence_report = None
        llm_used = False
        processing_time_ms = 100
        hypothesis = None

        def to_dict(self):
            return {
                "report_id": self.report_id,
                "investigation_id": self.investigation_id,
                "risk_score": self.risk_score,
            }

    return MockReport()


# ══════════════════════════════════════════════════════════════════
#  MODEL TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignModels:
    """Test campaign data models."""

    def test_campaign_incident_defaults(self):
        inc = CampaignIncident()
        assert inc.incident_id == ""
        assert inc.correlation_score == 0.0
        assert inc.risk_score == 0.0

    def test_campaign_incident_to_dict(self):
        inc = CampaignIncident(
            incident_id="inc-001",
            correlation_method=CorrelationMethod.IOC_SHARED,
            correlation_score=0.85,
            risk_score=90.0,
            root_cause="Phishing Campaign",
        )
        d = inc.to_dict()
        assert d["incident_id"] == "inc-001"
        assert d["correlation_score"] == 0.85
        assert d["risk_score"] == 90.0

    def test_infrastructure_cluster_defaults(self):
        cluster = InfrastructureCluster()
        assert cluster.shared_ips == []
        assert cluster.cluster_score == ClusterScore.MEDIUM

    def test_infrastructure_cluster_to_dict(self):
        cluster = InfrastructureCluster(
            shared_ips=["203.0.113.1"],
            shared_asns=["AS12345"],
            incident_ids=["inc-001", "inc-002"],
            cluster_score=ClusterScore.HIGH,
            confidence=0.85,
        )
        d = cluster.to_dict()
        assert d["shared_ip_count"] == 1
        assert d["related_incidents"] == 2
        assert d["cluster_score"] == "high"

    def test_threat_actor_attribution_defaults(self):
        attr = ThreatActorAttribution()
        assert attr.actor_name == ""
        assert attr.overall_confidence == AttributionConfidence.SPECULATIVE

    def test_threat_actor_attribution_to_dict(self):
        attr = ThreatActorAttribution(
            actor_name="APT29",
            actor_type="APT",
            confidence_score=0.85,
            overall_confidence=AttributionConfidence.HIGH,
            reasoning="TTP analysis suggests APT29",
        )
        d = attr.to_dict()
        assert d["actor_name"] == "APT29"
        assert d["overall_confidence"] == "high"
        assert d["confidence_score"] == 0.85

    def test_campaign_risk_defaults(self):
        risk = CampaignRisk()
        assert risk.severity == "medium"
        assert risk.overall_score == 0.0

    def test_campaign_timeline_event_to_dict(self):
        event = CampaignTimelineEvent(
            campaign_id="camp-001",
            event_type="campaign_created",
            title="Campaign created",
            confidence=1.0,
        )
        d = event.to_dict()
        assert d["campaign_id"] == "camp-001"
        assert d["event_type"] == "campaign_created"

    def test_hunt_suggestion_defaults(self):
        hunt = CampaignHuntSuggestion()
        assert hunt.priority == "medium"
        assert hunt.confidence == 0.0

    def test_threat_campaign_defaults(self):
        camp = ThreatCampaign()
        assert camp.status == CampaignStatus.IDENTIFIED
        assert camp.incidents == []
        assert camp.overall_confidence == 0.0

    def test_threat_campaign_to_dict(self):
        inc = CampaignIncident(incident_id="inc-001", risk_score=85.0)
        camp = ThreatCampaign(
            name="Test Campaign",
            status=CampaignStatus.ACTIVE,
            incidents=[inc],
            incident_count=1,
            overall_confidence=0.85,
        )
        d = camp.to_dict()
        assert d["name"] == "Test Campaign"
        assert d["status"] == "active"
        assert d["incident_count"] == 1
        assert d["overall_confidence"] == 0.85

    def test_campaign_status_values(self):
        assert CampaignStatus.IDENTIFIED.value == "identified"
        assert CampaignStatus.ACTIVE.value == "active"
        assert CampaignStatus.MONITORING.value == "monitoring"
        assert CampaignStatus.CONTAINED.value == "contained"
        assert CampaignStatus.CLOSED.value == "closed"

    def test_correlation_method_values(self):
        assert CorrelationMethod.IOC_SHARED.value == "ioc_shared"
        assert CorrelationMethod.INFRASTRUCTURE_SHARED.value == "infrastructure_shared"
        assert CorrelationMethod.TTP_SHARED.value == "ttp_shared"
        assert CorrelationMethod.ACTOR_ATTRIBUTED.value == "actor_attributed"

    def test_cluster_score_values(self):
        assert ClusterScore.VERY_HIGH.value == "very_high"
        assert ClusterScore.HIGH.value == "high"
        assert ClusterScore.MEDIUM.value == "medium"

    def test_attribution_confidence_values(self):
        assert AttributionConfidence.CONFIRMED.value == "confirmed"
        assert AttributionConfidence.HIGH.value == "high"
        assert AttributionConfidence.MODERATE.value == "moderate"
        assert AttributionConfidence.LOW.value == "low"
        assert AttributionConfidence.SPECULATIVE.value == "speculative"


# ══════════════════════════════════════════════════════════════════
#  IOC CORRELATION TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignIOCCorrelation:
    def test_correlate_two_reports(self, mock_report_phishing, mock_report_malware):
        corr = CampaignIOCCorrelation()
        result = corr.correlate_reports([mock_report_phishing, mock_report_malware])
        assert result["report_count"] == 2
        assert result["total_unique_iocs"] > 0


# ══════════════════════════════════════════════════════════════════
#  INFRASTRUCTURE CLUSTERING TESTS
# ══════════════════════════════════════════════════════════════════


class TestInfrastructureClustering:
    def test_cluster_reports(self, mock_report_phishing, mock_report_malware):
        cluster_engine = InfrastructureClusteringEngine()
        clusters = cluster_engine.cluster_reports([mock_report_phishing, mock_report_malware])
        assert len(clusters) >= 1
        if clusters:
            assert len(clusters[0].incident_ids) >= 2

    def test_score_calculation(self):
        cluster_engine = InfrastructureClusteringEngine()
        score = cluster_engine._calculate_cluster_score(
            incident_set={"a", "b"},
            ips={"203.0.113.1"},
            asns={"AS12345"},
            hosting={"host1"},
        )
        assert score > 0.3

    def test_score_to_enum(self):
        assert ClusterScore.VERY_HIGH.value == "very_high"


# ══════════════════════════════════════════════════════════════════
#  VICTIM CORRELATION TESTS
# ══════════════════════════════════════════════════════════════════


class TestVictimCorrelation:
    def test_correlate(self, mock_report_phishing, mock_report_malware):
        vc = VictimCorrelationEngine()
        result = vc.correlate([mock_report_phishing, mock_report_malware])
        assert result["total_reports"] == 2
        assert len(result["shared_domains"]) >= 1


# ══════════════════════════════════════════════════════════════════
#  CAMPAIGN CLASSIFIER TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignClassifier:
    def test_classify(self, mock_report_phishing, mock_report_malware):
        classifier = CampaignClassifier()
        result = classifier.classify_reports([mock_report_phishing, mock_report_malware])
        assert result["total_reports"] == 2
        assert "pattern_consistency_score" in result


# ══════════════════════════════════════════════════════════════════
#  ACTOR ATTRIBUTION TESTS
# ══════════════════════════════════════════════════════════════════


class TestActorAttribution:
    def test_attribution(self, mock_report_phishing, mock_report_malware):
        attr = ActorAttributionEngine()
        result = attr.attribute(None, [mock_report_phishing, mock_report_malware])
        assert result.actor_name != ""
        assert result.confidence_score >= 0

    def test_known_actors(self):
        assert "APT29" in ActorAttributionEngine()._known_actors


# ══════════════════════════════════════════════════════════════════
#  CAMPAIGN RISK TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignRisk:
    def test_assess_high_risk(self):
        risk_engine = CampaignRiskEngine()

        class MockCampaign:
            campaign_id = "camp-001"
            incidents = [
                CampaignIncident(incident_id="inc-001", risk_score=95.0),
                CampaignIncident(incident_id="inc-002", risk_score=85.0),
            ]
            infrastructure_clusters = [
                InfrastructureCluster(incident_ids=["inc-001", "inc-002"], confidence=0.8),
            ]
            victim_overlap = {"shared_domains": [{"value": "evil.com", "incident_count": 2}]}
            correlation_confidence = 0.85

        risk = risk_engine.assess(MockCampaign())
        assert risk.severity in ("critical", "high")
        assert risk.overall_score > 50
        assert risk.confidence > 0.5

    def test_assess_low_risk(self):
        risk_engine = CampaignRiskEngine()

        class MockCampaign:
            campaign_id = "camp-002"
            incidents = [CampaignIncident(incident_id="inc-001", risk_score=30.0)]
            infrastructure_clusters = []
            victim_overlap = {}
            correlation_confidence = 0.3

        risk = risk_engine.assess(MockCampaign())
        assert risk.severity == "low"
        assert risk.overall_score < 50


# ══════════════════════════════════════════════════════════════════
#  CAMPAIGN MEMORY TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignMemory:
    def test_store_and_get_campaign(self):
        memory = CampaignMemory()
        camp = ThreatCampaign(name="Test", incidents=[CampaignIncident(incident_id="inc-001")])
        memory.store_campaign(camp)
        assert memory.get_campaign(camp.campaign_id) == camp

    def test_list_campaigns(self):
        memory = CampaignMemory()
        camp1 = ThreatCampaign(name="Camp A")
        camp2 = ThreatCampaign(name="Camp B")
        memory.store_campaign(camp1)
        memory.store_campaign(camp2)
        campaigns = memory.list_campaigns()
        assert len(campaigns) == 2

    def test_delete_campaign(self):
        memory = CampaignMemory()
        camp = ThreatCampaign(name="Delete Me")
        memory.store_campaign(camp)
        assert memory.delete_campaign(camp.campaign_id) is True
        assert memory.get_campaign(camp.campaign_id) is None

    def test_statistics(self):
        memory = CampaignMemory()
        camp = ThreatCampaign(
            name="Test",
            incidents=[CampaignIncident(incident_id="inc-001")],
            incident_count=1,
        )
        memory.store_campaign(camp)
        stats = memory.get_statistics()
        assert stats["total_campaigns"] == 1
        assert stats["total_incidents"] == 1


# ══════════════════════════════════════════════════════════════════
#  CAMPAIGN ENGINE TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignEngine:
    def test_engine_initialization(self):
        engine = CampaignEngine()
        assert engine is not None
        assert engine._memory is not None

    def test_build_campaign(self, mock_report_phishing, mock_report_malware):
        engine = CampaignEngine()
        campaign = engine.build_campaign(
            reports=[mock_report_phishing, mock_report_malware],
            name="Test Campaign",
        )
        assert campaign.incident_count >= 2
        assert campaign.name == "Test Campaign"
        assert campaign.risk is not None

    def test_get_campaign(self, mock_report_phishing):
        engine = CampaignEngine()
        campaign = engine.build_campaign(reports=[mock_report_phishing], name="Get Test")
        retrieved = engine.get_campaign(campaign.campaign_id)
        assert retrieved is not None
        assert retrieved.name == "Get Test"

    def test_list_campaigns(self):
        engine = CampaignEngine()
        camp_list = engine.list_campaigns()
        assert isinstance(camp_list, list)

    def test_delete_campaign(self, mock_report_phishing):
        engine = CampaignEngine()
        campaign = engine.build_campaign(reports=[mock_report_phishing], name="Delete")
        cid = campaign.campaign_id
        assert engine.delete_campaign(cid) is True
        assert engine.get_campaign(cid) is None

    def test_campaign_graph(self, mock_report_phishing):
        engine = CampaignEngine()
        campaign = engine.build_campaign(reports=[mock_report_phishing], name="Graph Test")
        graph = engine.get_campaign_graph(campaign.campaign_id)
        assert graph is not None
        assert "nodes" in graph
        assert "edges" in graph
        assert graph["node_count"] > 0

    def test_campaign_timeline(self, mock_report_phishing):
        engine = CampaignEngine()
        campaign = engine.build_campaign(reports=[mock_report_phishing], name="Timeline Test")
        timeline = engine.get_campaign_timeline(campaign.campaign_id)
        assert isinstance(timeline, list)

    def test_campaign_report(self, mock_report_phishing):
        engine = CampaignEngine()
        campaign = engine.build_campaign(reports=[mock_report_phishing], name="Report Test")
        report = engine.get_campaign_report(campaign.campaign_id, report_type="summary")
        assert "error" not in report
        assert isinstance(report, dict)

    def test_campaign_statistics(self):
        engine = CampaignEngine()
        stats = engine.get_campaign_statistics()
        assert "total_campaigns" in stats

    def test_search_campaigns(self, mock_report_phishing):
        engine = CampaignEngine()
        engine.build_campaign(reports=[mock_report_phishing], name="Searchable Campaign")
        results = engine.search_campaigns("Searchable")
        assert len(results) >= 1
        assert results[0]["_search_score"] > 0

    def test_update_campaign(self, mock_report_phishing):
        engine = CampaignEngine()
        campaign = engine.build_campaign(reports=[mock_report_phishing], name="Update Test")
        updated = engine.update_campaign(campaign.campaign_id, {"name": "Updated Name"})
        assert updated is not None
        assert updated.name == "Updated Name"

    def test_merge_campaigns(self, mock_report_phishing, mock_report_malware):
        engine = CampaignEngine()
        c1 = engine.build_campaign(reports=[mock_report_phishing], name="Camp 1")
        c2 = engine.build_campaign(reports=[mock_report_malware], name="Camp 2")

        merged = engine.merge_campaigns([c1.campaign_id, c2.campaign_id], name="Merged")
        assert merged is not None
        assert merged.incident_count >= 2

        # Originals should be deleted
        assert engine.get_campaign(c1.campaign_id) is None
        assert engine.get_campaign(c2.campaign_id) is None


# ══════════════════════════════════════════════════════════════════
#  GRAPH & TIMELINE BUILDER TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignGraph:
    def test_build_campaign_graph(self):
        graph = CampaignGraphBuilder()
        camp = ThreatCampaign(
            name="Graph Campaign",
            incidents=[CampaignIncident(incident_id="inc-001")],
            infrastructure_clusters=[
                InfrastructureCluster(label="Cluster 1", incident_ids=["inc-001"]),
            ],
        )
        result = graph.build_campaign_graph(camp)
        assert result["node_count"] >= 2
        assert result["center_node"] == "campaign"


class TestCampaignTimeline:
    def test_build_timeline(self):
        timeline = CampaignTimelineBuilder()
        camp = ThreatCampaign(
            name="Timeline Campaign",
            incidents=[CampaignIncident(incident_id="inc-001")],
        )
        events = timeline.build_timeline(camp)
        assert len(events) >= 1


# ══════════════════════════════════════════════════════════════════
#  REPORT GENERATOR TESTS
# ══════════════════════════════════════════════════════════════════


class TestCampaignReportGenerator:
    @pytest.fixture
    def sample_campaign(self):
        inc = CampaignIncident(incident_id="inc-001", risk_score=85.0)
        cluster = InfrastructureCluster(
            label="Infra 1", incident_ids=["inc-001"],
            shared_ips=["203.0.113.1"],
            confidence=0.8,
        )
        return ThreatCampaign(
            name="Report Test",
            incidents=[inc],
            infrastructure_clusters=[cluster],
            risk=CampaignRisk(severity="high", overall_score=75.0),
        )

    def test_summary_report(self, sample_campaign):
        rgen = CampaignReportGenerator()
        report = rgen.generate_campaign_summary(sample_campaign)
        assert report["report_type"] == "campaign_summary"
        assert report["name"] == "Report Test"

    def test_executive_report(self, sample_campaign):
        rgen = CampaignReportGenerator()
        report = rgen.generate_executive_report(sample_campaign)
        assert report["report_type"] == "executive_campaign"
        assert "executive_summary" in report

    def test_executive_markdown(self, sample_campaign):
        rgen = CampaignReportGenerator()
        report = rgen.generate_executive_report(sample_campaign, fmt="markdown")
        assert isinstance(report, str)
        assert "Executive Campaign Report" in report

    def test_threat_intel_report(self, sample_campaign):
        rgen = CampaignReportGenerator()
        report = rgen.generate_threat_intel_report(sample_campaign)
        assert report["report_type"] == "threat_intel"

    def test_actor_report_no_actor(self, sample_campaign):
        rgen = CampaignReportGenerator()
        report = rgen.generate_actor_report(sample_campaign)
        assert "error" in report

    def test_infrastructure_report(self, sample_campaign):
        rgen = CampaignReportGenerator()
        report = rgen.generate_infrastructure_report(sample_campaign)
        assert report["report_type"] == "infrastructure"
        assert len(report["clusters"]) == 1

    def test_timeline_report(self, sample_campaign):
        rgen = CampaignReportGenerator()
        report = rgen.generate_timeline_report(sample_campaign)
        assert report["report_type"] == "timeline"
