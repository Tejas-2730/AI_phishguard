"""Tests for AI Analyst Attack Chain Builder."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.attack_chain_builder import (
    AttackChainBuilder,
    MITRE_TACTICS,
)
from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AttackChainModel,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCause,
    RootCauseType,
    EvidenceItem,
    EvidenceSource,
)


class TestAttackChainBuilder:
    """Test attack chain construction."""

    @pytest.fixture
    def builder(self):
        return AttackChainBuilder()

    def test_initialization(self, builder):
        """Test builder initializes."""
        assert len(MITRE_TACTICS) == 14  # 14 MITRE ATT&CK tactics

    def test_build_mitre_attack_chain_phishing(self, builder):
        """Test MITRE chain construction for phishing."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Phishing domain detected",
                confidence=0.9,
                data={"ioc_type": "domain", "value": "evil-phish.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        rc = RootCause(
            root_cause=RootCauseType.PHISHING_CAMPAIGN,
            confidence=0.85,
        )
        report = InvestigationReport(
            investigation_id="inv-001",
            evidence=evidence,
            root_cause=rc,
            risk_score=85.0,
            confidence=0.8,
        )

        chain = builder.build_mitre_attack_chain(report)
        assert chain.model == AttackChainModel.MITRE_ATTACK
        assert len(chain.stages) == 14
        assert chain.initial_access_vector != ""
        assert chain.primary_technique != ""
        assert chain.diamond_model is not None

    def test_build_kill_chain(self, builder):
        """Test Cyber Kill Chain construction."""
        rc = RootCause(
            root_cause=RootCauseType.DATA_EXFILTRATION,
            confidence=0.8,
        )
        report = InvestigationReport(
            investigation_id="inv-002",
            evidence=[],
            root_cause=rc,
            risk_score=75.0,
            confidence=0.7,
        )

        chain = builder.build_kill_chain(report)
        assert chain.model == AttackChainModel.CYBER_KILL_CHAIN
        assert len(chain.stages) == 7  # 7 kill chain stages

    def test_diamond_model(self, builder):
        """Test Diamond Model construction."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Malicious domain",
                confidence=0.9,
                data={"ioc_type": "domain", "value": "evil.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
            EvidenceItem(
                evidence_type="infrastructure_graph",
                summary="Infrastructure nodes",
                confidence=0.7,
                data={"nodes": [{"type": "server", "label": "web-01"}]},
                source=EvidenceSource.GRAPH_EXPLORER,
            ),
        ]
        rc = RootCause(
            root_cause=RootCauseType.MALICIOUS_HOSTING,
            confidence=0.7,
        )
        report = InvestigationReport(
            investigation_id="inv-003",
            evidence=evidence,
            root_cause=rc,
            risk_score=70.0,
            confidence=0.7,
        )

        chain = builder.build_mitre_attack_chain(report)
        dm = chain.diamond_model
        assert dm is not None
        assert "adversary" in dm
        assert "capability" in dm
        assert "infrastructure" in dm
        assert "victim" in dm

    def test_initial_access_vectors(self, builder):
        """Test initial access vector mapping."""
        # Phishing
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.9)
        report = InvestigationReport(
            investigation_id="inv-phish",
            evidence=[], root_cause=rc, risk_score=80, confidence=0.8,
        )
        chain = builder.build_mitre_attack_chain(report)
        assert "phishing" in chain.initial_access_vector.lower()

        # Data exfiltration
        rc2 = RootCause(root_cause=RootCauseType.DATA_EXFILTRATION, confidence=0.9)
        report2 = InvestigationReport(
            investigation_id="inv-exfil",
            evidence=[], root_cause=rc2, risk_score=80, confidence=0.8,
        )
        chain2 = builder.build_mitre_attack_chain(report2)
        assert "compromised" in chain2.initial_access_vector.lower() or "insider" in chain2.initial_access_vector.lower()

    def test_attacker_goal_mapping(self, builder):
        """Test attacker goal mapping."""
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.9)
        report = InvestigationReport(
            investigation_id="inv-goal",
            evidence=[], root_cause=rc, risk_score=80, confidence=0.8,
        )
        chain = builder.build_mitre_attack_chain(report)
        assert "credential" in chain.attacker_goal.lower() or "phishing" in chain.attacker_goal.lower()
