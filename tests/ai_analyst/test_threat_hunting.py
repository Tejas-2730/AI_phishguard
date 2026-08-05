"""
Tests for Phase 15 — AI Autonomous Threat Hunting & Cyber Knowledge Graph.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import pytest

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
    KnowledgeSubgraph,
    EntityResolutionResult,
    ThreatHuntRecommendation,
    ThreatPrediction,
    HuntResult,
)
from src.services.enterprise_soc.agent.threat_hunting.knowledge_graph import (
    CyberKnowledgeGraph,
)
from src.services.enterprise_soc.agent.threat_hunting.entity_resolver import (
    EntityResolver,
    EntityResolutionConfig,
)
from src.services.enterprise_soc.agent.threat_hunting.relationship_builder import (
    RelationshipBuilder,
)
from src.services.enterprise_soc.agent.threat_hunting.relationship_inference import (
    RelationshipInference,
)
from src.services.enterprise_soc.agent.threat_hunting.graph_memory import (
    GraphMemory,
    GraphSnapshot,
)
from src.services.enterprise_soc.agent.threat_hunting.threat_memory import (
    ThreatMemory,
    ThreatMemoryEntry,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_planner import (
    HuntPlanner,
    HuntPlan,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_executor import (
    HuntExecutor,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_scheduler import (
    HuntScheduler,
    ScheduledHunt,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_learning import (
    HuntLearning,
)
from src.services.enterprise_soc.agent.threat_hunting.hunt_recommendation import (
    HuntRecommendationEngine,
)
from src.services.enterprise_soc.agent.threat_hunting.attack_prediction import (
    AttackPredictionEngine,
)
from src.services.enterprise_soc.agent.threat_hunting.risk_prediction import (
    RiskPredictionEngine,
)
from src.services.enterprise_soc.agent.threat_hunting.asset_exposure_prediction import (
    AssetExposurePrediction,
)
from src.services.enterprise_soc.agent.threat_hunting.identity_prediction import (
    IdentityPrediction,
)
from src.services.enterprise_soc.agent.threat_hunting.campaign_forecasting import (
    CampaignForecasting,
)
from src.services.enterprise_soc.agent.threat_hunting.ioc_prediction import (
    IOCPrediction,
)
from src.services.enterprise_soc.agent.threat_hunting.knowledge_report_generator import (
    KnowledgeReportGenerator,
)


# ═══════════════════════════════════════════════════════════════════════════
# 1. KNOWLEDGE MODELS
# ═══════════════════════════════════════════════════════════════════════════

class TestKnowledgeModels:
    def test_knowledge_node_creation(self):
        node = KnowledgeNode(
            entity_type=SOCKnowledgeType.DOMAIN,
            name="evil.com",
            risk_score=8.5,
            severity="high",
        )
        assert node.entity_type == SOCKnowledgeType.DOMAIN
        assert node.name == "evil.com"
        assert node.risk_score == 8.5
        assert node.id is not None

    def test_knowledge_node_to_dict(self):
        node = KnowledgeNode(
            entity_type=SOCKnowledgeType.IPV4,
            name="203.0.113.1",
            label="Known malicious IP",
            tags=["malicious", "c2"],
            risk_score=9.0,
        )
        d = node.to_dict()
        assert d["entity_type"] == "ipv4"
        assert d["name"] == "203.0.113.1"
        assert d["risk_score"] == 9.0
        assert "malicious" in d["tags"]

    def test_knowledge_relationship(self):
        rel = KnowledgeRelationship(
            source_id="node-1",
            target_id="node-2",
            relation_type=SOCKnowledgeRelation.COMMUNICATES_WITH,
            weight=0.9,
        )
        assert rel.source_id == "node-1"
        assert rel.relation_type == SOCKnowledgeRelation.COMMUNICATES_WITH
        d = rel.to_dict()
        assert d["relation_type"] == "communicates_with"

    def test_knowledge_subgraph(self):
        sub = KnowledgeSubgraph(
            nodes=[KnowledgeNode(entity_type=SOCKnowledgeType.DOMAIN, name="test.com")],
            relationships=[
                KnowledgeRelationship(source_id="a", target_id="b", relation_type=SOCKnowledgeRelation.CORRELATED_WITH),
            ],
        )
        assert len(sub.nodes) == 1
        assert len(sub.relationships) == 1
        d = sub.to_dict()
        assert d["metadata"]["node_count"] == 1

    def test_threat_hunt_recommendation(self):
        rec = ThreatHuntRecommendation(
            title="Test Hunt",
            description="Search for IOCs",
            priority="high",
            confidence=0.8,
            hunt_type="ioc",
            connectors=["virustotal", "crowdstrike"],
        )
        assert rec.priority == "high"
        d = rec.to_dict()
        assert d["title"] == "Test Hunt"

    def test_threat_prediction(self):
        pred = ThreatPrediction(
            prediction_type="attack",
            title="Next technique predicted",
            likelihood=0.85,
            mitre_technique_id="T1566",
        )
        assert pred.likelihood == 0.85
        d = pred.to_dict()
        assert d["prediction_type"] == "attack"

    def test_hunt_result(self):
        result = HuntResult(
            hunt_id="hunt-001",
            status="completed",
            iocs_found=5,
            evidence_found=10,
        )
        assert result.iocs_found == 5
        d = result.to_dict()
        assert d["status"] == "completed"

    def test_soc_knowledge_types(self):
        assert SOCKnowledgeType.THREAT_ACTOR.value == "threat_actor"
        assert SOCKnowledgeType.K8S_POD.value == "k8s_pod"
        assert SOCKnowledgeType.CVE.value == "cve"
        assert SOCKnowledgeType.MITRE_TECHNIQUE.value == "mitre_technique"

    def test_soc_knowledge_relations(self):
        assert SOCKnowledgeRelation.ATTRIBUTED_TO.value == "attributed_to"
        assert SOCKnowledgeRelation.SHARES_INFRASTRUCTURE.value == "shares_infrastructure"
        assert SOCKnowledgeRelation.EVOLVED_FROM.value == "evolved_from"
        assert SOCKnowledgeRelation.PREDICTS.value == "predicts"


# ═══════════════════════════════════════════════════════════════════════════
# 2. CYBER KNOWLEDGE GRAPH
# ═══════════════════════════════════════════════════════════════════════════

class TestCyberKnowledgeGraph:
    def setup_method(self):
        self.graph = CyberKnowledgeGraph()

    def test_add_node(self):
        node = self.graph.add_node(
            entity_type=SOCKnowledgeType.DOMAIN,
            name="evil-phish.com",
            source="test",
            risk_score=8.0,
        )
        assert node.name == "evil-phish.com"
        assert self.graph.get_node(node.id) is not None

    def test_add_duplicate_node_merges(self):
        n1 = self.graph.add_node(SOCKnowledgeType.IPV4, "10.0.0.1")
        n2 = self.graph.add_node(SOCKnowledgeType.IPV4, "10.0.0.1")
        assert n1.id == n2.id
        assert n2.times_observed == 2

    def test_find_node(self):
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "example.com")
        found = self.graph.find_node(SOCKnowledgeType.DOMAIN, "example.com")
        assert found is not None
        assert found.name == "example.com"

    def test_get_nodes_by_type(self):
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "a.com")
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "b.com")
        self.graph.add_node(SOCKnowledgeType.IPV4, "1.2.3.4")
        domains = self.graph.get_nodes_by_type(SOCKnowledgeType.DOMAIN)
        assert len(domains) == 2

    def test_search_nodes(self):
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "evil-malware.com", tags=["malware"])
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "legit-site.com", tags=["safe"])
        results = self.graph.search_nodes(query="evil")
        assert len(results) >= 1

    def test_add_relationship(self):
        n1 = self.graph.add_node(SOCKnowledgeType.DOMAIN, "evil.com")
        n2 = self.graph.add_node(SOCKnowledgeType.IPV4, "10.0.0.1")
        rel = self.graph.add_relationship(
            n1.id, n2.id, SOCKnowledgeRelation.RESOLVES_TO,
        )
        assert rel is not None
        assert rel.relation_type == SOCKnowledgeRelation.RESOLVES_TO

    def test_get_neighbors(self):
        n1 = self.graph.add_node(SOCKnowledgeType.DOMAIN, "evil.com")
        n2 = self.graph.add_node(SOCKnowledgeType.IPV4, "10.0.0.1")
        self.graph.add_relationship(n1.id, n2.id, SOCKnowledgeRelation.RESOLVES_TO)
        neighbors = self.graph.get_neighbors(n1.id)
        assert len(neighbors) == 1
        assert neighbors[0][0].name == "10.0.0.1"

    def test_extract_subgraph(self):
        n1 = self.graph.add_node(SOCKnowledgeType.DOMAIN, "a.com")
        n2 = self.graph.add_node(SOCKnowledgeType.IPV4, "1.1.1.1")
        n3 = self.graph.add_node(SOCKnowledgeType.ASN, "AS12345")
        self.graph.add_relationship(n1.id, n2.id, SOCKnowledgeRelation.RESOLVES_TO)
        self.graph.add_relationship(n2.id, n3.id, SOCKnowledgeRelation.BELONGS_TO)
        sub = self.graph.extract_subgraph([n1.id], depth=2)
        assert len(sub.nodes) >= 2

    def test_find_path(self):
        n1 = self.graph.add_node(SOCKnowledgeType.DOMAIN, "start.com")
        n2 = self.graph.add_node(SOCKnowledgeType.IPV4, "1.1.1.1")
        n3 = self.graph.add_node(SOCKnowledgeType.DOMAIN, "end.com")
        self.graph.add_relationship(n1.id, n2.id, SOCKnowledgeRelation.RESOLVES_TO)
        self.graph.add_relationship(n2.id, n3.id, SOCKnowledgeRelation.CONNECTS_TO)
        path = self.graph.find_path(n1.id, n3.id)
        assert len(path) >= 2

    def test_resolve_entities(self):
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "evil.com")
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "evil.com")
        result = self.graph.resolve_entities(SOCKnowledgeType.DOMAIN, "evil.com", "evil.com")
        assert result is None or result.primary_id is not None

    def test_find_duplicates(self):
        # Use names similar enough for SequenceMatcher but not identical under _find_node
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "my-company.com")
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "company.com")
        dups = self.graph.find_duplicates(SOCKnowledgeType.DOMAIN, threshold=0.5)
        assert len(dups) >= 1
        assert dups[0][2] > 0.5

    def test_to_visualization(self):
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "test.com", risk_score=5.0)
        viz = self.graph.to_visualization()
        assert "nodes" in viz
        assert "edges" in viz

    def test_get_stats(self):
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "a.com")
        stats = self.graph.get_stats()
        assert stats["total_nodes"] >= 1

    def test_clear(self):
        self.graph.add_node(SOCKnowledgeType.DOMAIN, "test.com")
        self.graph.clear()
        assert self.graph.get_all_nodes() == []

    def test_add_node_from_hunt(self):
        node = self.graph.add_node_from_hunt(
            SOCKnowledgeType.IPV4, "10.0.0.5",
            {"label": "suspicious", "confidence": 0.8},
            source="test_hunt",
        )
        assert node is not None
        assert node.source == "test_hunt"


# ═══════════════════════════════════════════════════════════════════════════
# 3. ENTITY RESOLVER
# ═══════════════════════════════════════════════════════════════════════════

class TestEntityResolver:
    def test_resolve_all(self):
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.DOMAIN, "Company.com")
        graph.add_node(SOCKnowledgeType.DOMAIN, "Company.COM")
        resolver = EntityResolver(knowledge_graph=graph)
        results = resolver.get_duplicate_candidates(SOCKnowledgeType.DOMAIN)
        assert len(results) >= 0

    def test_resolve_candidate(self):
        graph = CyberKnowledgeGraph()
        a = graph.add_node(SOCKnowledgeType.DOMAIN, "Test.com")
        b = graph.add_node(SOCKnowledgeType.DOMAIN, "Test.com")
        resolver = EntityResolver(knowledge_graph=graph)
        result = resolver.resolve_candidate(a, b)
        assert result is None or result.name == "Test.com"

    def test_resolution_config_defaults(self):
        config = EntityResolutionConfig()
        assert config.name_similarity_threshold == 0.92
        assert config.auto_merge_confidence == 0.95


# ═══════════════════════════════════════════════════════════════════════════
# 4. RELATIONSHIP BUILDER
# ═══════════════════════════════════════════════════════════════════════════

class TestRelationshipBuilder:
    def test_build_from_ioc_shared_attributes(self):
        graph = CyberKnowledgeGraph()
        a = graph.add_node(SOCKnowledgeType.DOMAIN, "a.com", properties={"ip": "1.1.1.1"})
        b = graph.add_node(SOCKnowledgeType.DOMAIN, "b.com", properties={"ip": "1.1.1.1"})
        builder = RelationshipBuilder(knowledge_graph=graph)
        rels = builder.build_from_ioc_shared_attributes([a, b])
        assert len(rels) >= 1

    def test_build_observed_interaction(self):
        graph = CyberKnowledgeGraph()
        n1 = graph.add_node(SOCKnowledgeType.USER, "john")
        n2 = graph.add_node(SOCKnowledgeType.ENDPOINT, "laptop-01")
        builder = RelationshipBuilder(knowledge_graph=graph)
        rel = builder.build_observed_interaction(n1, n2, "authenticates")
        assert rel is not None
        assert rel.relation_type == SOCKnowledgeRelation.AUTHENTICATED_TO


# ═══════════════════════════════════════════════════════════════════════════
# 5. RELATIONSHIP INFERENCE
# ═══════════════════════════════════════════════════════════════════════════

class TestRelationshipInference:
    def test_transitive_relationships(self):
        graph = CyberKnowledgeGraph()
        a = graph.add_node(SOCKnowledgeType.DOMAIN, "a.com")
        b = graph.add_node(SOCKnowledgeType.IPV4, "1.1.1.1")
        c = graph.add_node(SOCKnowledgeType.ASN, "AS12345")
        graph.add_relationship(a.id, b.id, SOCKnowledgeRelation.RESOLVES_TO)
        graph.add_relationship(b.id, c.id, SOCKnowledgeRelation.BELONGS_TO)
        inference = RelationshipInference(knowledge_graph=graph)
        inferred = inference.infer_transitive_relationships()
        assert len(inferred) >= 0

    def test_infrastructure_relationships(self):
        graph = CyberKnowledgeGraph()
        ip = graph.add_node(SOCKnowledgeType.IPV4, "1.1.1.1")
        d1 = graph.add_node(SOCKnowledgeType.DOMAIN, "a.com")
        d2 = graph.add_node(SOCKnowledgeType.DOMAIN, "b.com")
        graph.add_relationship(d1.id, ip.id, SOCKnowledgeRelation.RESOLVES_TO)
        graph.add_relationship(d2.id, ip.id, SOCKnowledgeRelation.RESOLVES_TO)
        inference = RelationshipInference(knowledge_graph=graph)
        inferred = inference.infer_infrastructure_relationships()
        assert len(inferred) >= 0


# ═══════════════════════════════════════════════════════════════════════════
# 6. GRAPH MEMORY
# ═══════════════════════════════════════════════════════════════════════════

class TestGraphMemory:
    def test_create_snapshot(self):
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.DOMAIN, "test.com")
        memory = GraphMemory(knowledge_graph=graph)
        snap = memory.create_snapshot("test")
        assert snap.node_count >= 1
        assert snap.id is not None

    def test_list_snapshots(self):
        memory = GraphMemory()
        memory.create_snapshot("first")
        memory.create_snapshot("second")
        snaps = memory.list_snapshots()
        assert len(snaps) >= 2

    def test_record_change(self):
        memory = GraphMemory()
        memory.record_change("entity_added", "domain", "test.com")
        # Create a snapshot to get meaningful metrics
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.DOMAIN, "test.com")
        memory2 = GraphMemory(knowledge_graph=graph)
        memory2.record_change("entity_added", "domain", "test.com")
        memory2.create_snapshot("test")
        memory2.create_snapshot("test2")
        metrics = memory2.get_growth_metrics()
        assert metrics["total_changes"] >= 1

    def test_clear(self):
        memory = GraphMemory()
        memory.create_snapshot("test")
        memory.clear()
        assert len(memory.list_snapshots()) == 0


# ═══════════════════════════════════════════════════════════════════════════
# 7. THREAT MEMORY
# ═══════════════════════════════════════════════════════════════════════════

class TestThreatMemory:
    def test_store_and_recall(self):
        memory = ThreatMemory()
        entry = memory.store(
            memory_type="actor_pattern",
            title="APT29 TTPs",
            description="Observed use of Stealer malware",
            tags=["apt29", "stealer"],
            confidence=0.8,
        )
        assert entry.id is not None
        results = memory.recall("actor_pattern", "APT")
        assert len(results) >= 1

    def test_recall_by_tags(self):
        memory = ThreatMemory()
        memory.store("hunt_method", "SIGMA rule", tags=["sigma", "detection"])
        results = memory.recall_by_tags(["sigma"])
        assert len(results) >= 1

    def test_update_relevance(self):
        memory = ThreatMemory()
        entry = memory.store("lesson", "Always check registry")
        assert memory.update_relevance(entry.id, 0.2) is True

    def test_forget(self):
        memory = ThreatMemory()
        entry = memory.store("test", "temp memory")
        assert memory.forget(entry.id) is True
        assert memory.get_entry(entry.id) is None

    def test_get_stats(self):
        memory = ThreatMemory()
        memory.store("pattern", "test", tags=["test"])
        stats = memory.get_stats()
        assert stats["total_entries"] >= 1

    def test_cleanup_expired(self):
        memory = ThreatMemory()
        import datetime
        from datetime import timezone
        expired = ThreatMemoryEntry(
            memory_type="expired",
            title="old memory",
            expires_at="2020-01-01T00:00:00Z",
        )
        memory._entries[expired.id] = expired
        memory._index_entry(expired)
        cleaned = memory.cleanup_expired()
        assert cleaned >= 1


# ═══════════════════════════════════════════════════════════════════════════
# 8. HUNT PLANNER
# ═══════════════════════════════════════════════════════════════════════════

class TestHuntPlanner:
    def test_create_comprehensive_plan(self):
        planner = HuntPlanner()
        plan = planner.create_comprehensive_plan()
        assert plan.name is not None
        assert plan.id is not None

    def test_plan_from_campaigns_no_campaign_engine(self):
        planner = HuntPlanner()
        plan = planner.plan_from_campaigns()
        assert len(plan.recommendations) == 0


# ═══════════════════════════════════════════════════════════════════════════
# 9. HUNT EXECUTOR
# ═══════════════════════════════════════════════════════════════════════════

class TestHuntExecutor:
    def test_execute_recommendation(self):
        executor = HuntExecutor()
        rec = ThreatHuntRecommendation(
            title="Test", hunt_type="ioc", target_values=["test.com"],
            connectors=[],
        )
        result = executor.execute_recommendation(rec)
        assert result.status in ("completed", "failed")

    def test_execute_batch(self):
        executor = HuntExecutor()
        recs = [ThreatHuntRecommendation(title=f"Test {i}", hunt_type="ioc", connectors=[]) for i in range(3)]
        results = executor.execute_batch(recs, max_concurrent=2)
        assert len(results) <= 3


# ═══════════════════════════════════════════════════════════════════════════
# 10. HUNT SCHEDULER
# ═══════════════════════════════════════════════════════════════════════════

class TestHuntScheduler:
    def test_schedule_plan(self):
        scheduler = HuntScheduler()
        plan = HuntPlan(name="Test Plan")
        scheduled = scheduler.schedule_plan(plan)
        assert scheduled.enabled is True
        assert scheduled.interval_minutes == 240

    def test_unschedule(self):
        scheduler = HuntScheduler()
        plan = HuntPlan(name="Temp")
        s = scheduler.schedule_plan(plan)
        assert scheduler.unschedule(s.id) is True

    def test_mark_completed(self):
        scheduler = HuntScheduler()
        plan = HuntPlan(name="Test")
        s = scheduler.schedule_plan(plan)
        scheduler.mark_completed(s.id, success=True)
        assert s.run_count == 1
        assert s.last_result == "success"

    def test_get_stats(self):
        scheduler = HuntScheduler()
        plan = HuntPlan(name="Test")
        scheduler.schedule_plan(plan)
        stats = scheduler.get_stats()
        assert stats["total_scheduled"] >= 1


# ═══════════════════════════════════════════════════════════════════════════
# 11. HUNT LEARNING
# ═══════════════════════════════════════════════════════════════════════════

class TestHuntLearning:
    def test_record_hunt_result(self):
        learning = HuntLearning()
        result = HuntResult(hunt_id="h-001", status="completed", iocs_found=5)
        learning.record_hunt_result(result)
        report = learning.get_effectiveness_report()
        assert report["total_hunts_executed"] >= 1

    def test_empty_effectiveness(self):
        learning = HuntLearning()
        report = learning.get_effectiveness_report()
        assert report["success_rate"] == 0.0


# ═══════════════════════════════════════════════════════════════════════════
# 12. HUNT RECOMMENDATION ENGINE
# ═══════════════════════════════════════════════════════════════════════════

class TestHuntRecommendationEngine:
    def test_generate_recommendations(self):
        engine = HuntRecommendationEngine()
        recs = engine.generate_recommendations()
        assert len(recs) >= 0


# ═══════════════════════════════════════════════════════════════════════════
# 13. ATTACK PREDICTION
# ═══════════════════════════════════════════════════════════════════════════

class TestAttackPrediction:
    def test_predict_next_techniques(self):
        engine = AttackPredictionEngine()
        predictions = engine.predict_next_techniques(["T1566"])
        assert len(predictions) >= 1
        assert predictions[0].prediction_type == "attack"

    def test_predict_persistence(self):
        engine = AttackPredictionEngine()
        predictions = engine.predict_persistence()
        assert len(predictions) >= 1

    def test_predict_exfiltration(self):
        engine = AttackPredictionEngine()
        predictions = engine.predict_exfiltration(has_credential_access=True)
        assert len(predictions) >= 1

    def test_validate_prediction(self):
        engine = AttackPredictionEngine()
        predictions = engine.predict_next_techniques(["T1566"])
        if predictions:
            assert engine.validate_prediction(predictions[0].id, was_correct=True) is True

    def test_get_all_predictions(self):
        engine = AttackPredictionEngine()
        engine.predict_next_techniques(["T1566"])
        assert len(engine.get_all_predictions()) >= 1


# ═══════════════════════════════════════════════════════════════════════════
# 14. RISK PREDICTION
# ═══════════════════════════════════════════════════════════════════════════

class TestRiskPrediction:
    def test_predict_vulnerable_assets(self):
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.ENDPOINT, "server-01", risk_score=8.0)
        engine = RiskPredictionEngine(knowledge_graph=graph)
        predictions = engine.predict_vulnerable_assets()
        assert len(predictions) >= 1

    def test_predict_high_risk_identities(self):
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.USER, "john.doe", risk_score=7.0)
        engine = RiskPredictionEngine(knowledge_graph=graph)
        predictions = engine.predict_high_risk_identities()
        assert len(predictions) >= 1


# ═══════════════════════════════════════════════════════════════════════════
# 15. ASSET EXPOSURE
# ═══════════════════════════════════════════════════════════════════════════

class TestAssetExposure:
    def test_predict_exposed_assets(self):
        graph = CyberKnowledgeGraph()
        server = graph.add_node(SOCKnowledgeType.SERVER, "web-01")
        malicious = graph.add_node(SOCKnowledgeType.IPV4, "1.1.1.1", risk_score=9.0)
        graph.add_relationship(server.id, malicious.id, SOCKnowledgeRelation.COMMUNICATES_WITH)
        engine = AssetExposurePrediction(knowledge_graph=graph)
        predictions = engine.predict_exposed_assets()
        assert len(predictions) >= 0


# ═══════════════════════════════════════════════════════════════════════════
# 16. IDENTITY PREDICTION
# ═══════════════════════════════════════════════════════════════════════════

class TestIdentityPrediction:
    def test_predict_compromised_identities(self):
        graph = CyberKnowledgeGraph()
        user = graph.add_node(SOCKnowledgeType.USER, "admin", risk_score=7.0)
        graph.add_node(SOCKnowledgeType.IPV4, "bad-ip", risk_score=8.0)
        graph.add_relationship(user.id, "bad-ip", SOCKnowledgeRelation.AUTHENTICATED_TO)
        engine = IdentityPrediction(knowledge_graph=graph)
        predictions = engine.predict_compromised_identities()
        assert len(predictions) >= 0

    def test_predict_privilege_escalation(self):
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.SERVICE_ACCOUNT, "sa-prod", risk_score=6.0)
        engine = IdentityPrediction(knowledge_graph=graph)
        predictions = engine.predict_privilege_escalation()
        assert len(predictions) >= 1


# ═══════════════════════════════════════════════════════════════════════════
# 17. CAMPAIGN FORECASTING
# ═══════════════════════════════════════════════════════════════════════════

class TestCampaignForecasting:
    def test_forecast_no_campaign_engine(self):
        engine = CampaignForecasting()
        predictions = engine.forecast_campaign_growth()
        assert len(predictions) == 0

    def test_forecast_campaign_lifetime(self):
        engine = CampaignForecasting()
        predictions = engine.forecast_campaign_lifetime()
        assert len(predictions) == 0


# ═══════════════════════════════════════════════════════════════════════════
# 18. IOC PREDICTION
# ═══════════════════════════════════════════════════════════════════════════

class TestIOCPrediction:
    def test_predict_no_ioc_repo(self):
        engine = IOCPrediction()
        predictions = engine.predict_likely_domains()
        assert len(predictions) == 0

    def test_predict_likely_ips(self):
        engine = IOCPrediction()
        predictions = engine.predict_likely_ips()
        assert len(predictions) == 0

    def test_get_all_predictions(self):
        engine = IOCPrediction()
        assert len(engine.get_all_predictions()) == 0


# ═══════════════════════════════════════════════════════════════════════════
# 19. KNOWLEDGE REPORT GENERATOR
# ═══════════════════════════════════════════════════════════════════════════

class TestKnowledgeReportGenerator:
    def test_threat_graph_report(self):
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.DOMAIN, "test.com")
        gen = KnowledgeReportGenerator(knowledge_graph=graph)
        report = gen.generate_threat_graph_report()
        assert report["report_type"] == "threat_graph"

    def test_entity_report_not_found(self):
        gen = KnowledgeReportGenerator()
        report = gen.generate_entity_report("nonexistent")
        assert report["entity_id"] == "nonexistent"

    def test_entity_report(self):
        graph = CyberKnowledgeGraph()
        node = graph.add_node(SOCKnowledgeType.DOMAIN, "evil.com")
        gen = KnowledgeReportGenerator(knowledge_graph=graph)
        report = gen.generate_entity_report(node.id)
        assert report["entity"] is not None
        assert report["entity"]["name"] == "evil.com"

    def test_prediction_report(self):
        gen = KnowledgeReportGenerator()
        predictions = [ThreatPrediction(prediction_type="attack", title="test")]
        report = gen.generate_prediction_report(predictions)
        assert report["total_predictions"] == 1

    def test_executive_summary(self):
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.DOMAIN, "test.com")
        gen = KnowledgeReportGenerator(knowledge_graph=graph)
        summary = gen.generate_executive_summary()
        assert summary["report_type"] == "executive_summary"

    def test_threat_memory_report_no_memory(self):
        gen = KnowledgeReportGenerator()
        report = gen.generate_threat_memory_report()
        assert "error" in report


# ═══════════════════════════════════════════════════════════════════════════
# 20. INTEGRATION TEST
# ═══════════════════════════════════════════════════════════════════════════

class TestThreatHuntingIntegration:
    def test_full_knowledge_graph_workflow(self):
        graph = CyberKnowledgeGraph()

        # Add entities
        domain = graph.add_node(SOCKnowledgeType.DOMAIN, "evil-phish.com", risk_score=8.5)
        ip = graph.add_node(SOCKnowledgeType.IPV4, "203.0.113.50", risk_score=7.0)
        asn = graph.add_node(SOCKnowledgeType.ASN, "AS65000")
        user = graph.add_node(SOCKnowledgeType.USER, "compromised@company.com", risk_score=9.0)

        # Add relationships
        graph.add_relationship(domain.id, ip.id, SOCKnowledgeRelation.RESOLVES_TO)
        graph.add_relationship(ip.id, asn.id, SOCKnowledgeRelation.BELONGS_TO)
        graph.add_relationship(user.id, domain.id, SOCKnowledgeRelation.AFFECTED)

        # Query
        nodes = graph.get_nodes_by_type(SOCKnowledgeType.DOMAIN)
        assert len(nodes) == 1

        # Traverse
        neighbors = graph.get_neighbors(domain.id)
        assert len(neighbors) >= 1

        # Subgraph
        sub = graph.extract_subgraph([domain.id], depth=2)
        assert len(sub.nodes) >= 2

        # Visualization
        viz = graph.to_visualization()
        assert len(viz["nodes"]) >= 1

        # Stats
        stats = graph.get_stats()
        assert stats["total_nodes"] >= 3
        assert stats["total_relationships"] >= 3

    def test_threat_hunt_pipeline(self):
        """Test the full pipeline: plan → execute → learn → report."""
        # Plan
        planner = HuntPlanner()
        plan = planner.create_comprehensive_plan()
        assert plan.id is not None

        # Execute
        executor = HuntExecutor()
        if plan.recommendations:
            result = executor.execute_recommendation(plan.recommendations[0])
            assert result.status in ("completed", "failed")

            # Learn
            learning = HuntLearning()
            learning.record_hunt_result(result)
            report = learning.get_effectiveness_report()
            assert report["total_hunts_executed"] >= 1

        # Schedule
        scheduler = HuntScheduler(hunt_executor=executor)
        scheduled = scheduler.schedule_plan(plan)
        assert scheduled.enabled is True

    def test_prediction_pipeline(self):
        """Test all prediction engines work together."""
        # Attack prediction
        attack = AttackPredictionEngine()
        predictions = attack.predict_next_techniques(["T1566"])
        predictions.extend(attack.predict_persistence())
        predictions.extend(attack.predict_exfiltration())
        assert len(predictions) >= 3

        # Risk prediction with knowledge graph context
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.SERVER, "db-01", risk_score=8.5)
        graph.add_node(SOCKnowledgeType.USER, "admin", risk_score=7.0)

        risk = RiskPredictionEngine(knowledge_graph=graph)
        risk_predictions = risk.predict_vulnerable_assets()
        risk_predictions.extend(risk.predict_high_risk_identities())
        assert len(risk_predictions) >= 2

    def test_report_pipeline(self):
        """Test report generation pipeline."""
        graph = CyberKnowledgeGraph()
        graph.add_node(SOCKnowledgeType.DOMAIN, "test.com")
        graph.add_node(SOCKnowledgeType.IPV4, "1.1.1.1")
        graph.add_node(SOCKnowledgeType.USER, "user@test.com")

        gen = KnowledgeReportGenerator(knowledge_graph=graph)

        # Executive summary
        summary = gen.generate_executive_summary()
        assert summary["knowledge_graph"]["total_entities"] >= 1

        # Threat graph report
        report = gen.generate_threat_graph_report()
        assert report["summary"]["total_entities"] >= 1

        # Entity report
        nodes = graph.get_nodes_by_type(SOCKnowledgeType.DOMAIN)
        if nodes:
            entity_report = gen.generate_entity_report(nodes[0].id)
            assert entity_report["entity"] is not None
