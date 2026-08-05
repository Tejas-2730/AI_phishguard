"""
PhishGuard AI – Specialized Multi-Agents
===========================================
Phase 17: Every specialized AI agent is a worker that orchestrates existing engines.
No agent duplicates existing logic — each delegates to existing subsystems.

Agents:
  - InvestigatorAgent     → InvestigationEngine (Phase 12.2)
  - ReasoningAgent        → AIReasoningEngine (Phase 12.3)
  - CampaignAgent         → CampaignEngine (Phase 14)
  - ThreatHunterAgent     → ThreatHuntingOrchestrator (Phase 15)
  - KnowledgeGraphAgent   → CyberKnowledgeGraph (Phase 15)
  - RiskAgent             → Risk analysis via priority/confidence engines
  - PredictionAgent       → Prediction engines (Phase 15)
  - SOARAgent             → AutonomousResponseEngine (Phase 12.4)
  - ExecutiveAdvisorAgent → Reporting engines
  - GovernanceAgent       → Governance engine (Phase 16)
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class InvestigatorAgent:
    """
    Investigator Agent — orchestrates InvestigationEngine (Phase 12.2).

    Delegates to existing InvestigationEngine for evidence collection,
    attack path reconstruction, and root cause analysis.
    Never duplicates investigation logic.
    """

    def __init__(self, investigation_engine: Any = None) -> None:
        self._engine = investigation_engine

    @property
    def agent_type(self) -> str: return "investigator"
    @property
    def name(self) -> str: return "Investigator Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        if not self._engine:
            return {"status": "unavailable", "error": "InvestigationEngine not available"}
        try:
            report = self._engine.investigate(
                decision=task.get("decision"),
                event_data=task.get("context", {}),
            )
            return {
                "status": "completed",
                "investigation_id": report.investigation_id if hasattr(report, 'investigation_id') else "",
                "evidence_count": len(getattr(report, 'evidence', [])),
                "root_cause": getattr(report, 'root_cause', None),
            }
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class ReasoningAgent:
    """
    Reasoning Agent — orchestrates AIReasoningEngine (Phase 12.3).

    Delegates to existing AIReasoningEngine for threat analysis,
    attack classification, MITRE mapping, and explanation generation.
    """

    def __init__(self, reasoning_engine: Any = None) -> None:
        self._engine = reasoning_engine

    @property
    def agent_type(self) -> str: return "reasoning_agent"
    @property
    def name(self) -> str: return "Reasoning Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        if not self._engine:
            return {"status": "unavailable", "error": "AIReasoningEngine not available"}
        try:
            reasoning = self._engine.analyze(
                investigation_id=task.get("investigation_id", ""),
                evidence=task.get("evidence", []),
                context=task.get("context", {}),
            )
            return {
                "status": "completed",
                "reasoning_id": getattr(reasoning, 'reasoning_id', ''),
                "confidence": getattr(reasoning, 'confidence', 0.0),
                "recommendations": getattr(reasoning, 'recommendations', []),
            }
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class CampaignAgent:
    """
    Campaign Agent — orchestrates CampaignEngine (Phase 14).

    Delegates to CampaignEngine for campaign correlation,
    infrastructure clustering, victim correlation, and actor attribution.
    """

    def __init__(self, campaign_engine: Any = None) -> None:
        self._engine = campaign_engine

    @property
    def agent_type(self) -> str: return "campaign_agent"
    @property
    def name(self) -> str: return "Campaign Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        if not self._engine:
            return {"status": "unavailable", "error": "CampaignEngine not available"}
        try:
            result = self._engine.analyze_domain(
                domain=task.get("domain", ""),
                collector_results=task.get("context", {}),
            )
            return {
                "status": "completed",
                "campaigns_found": getattr(result, 'campaign_count', 0),
                "threat_actors": getattr(result, 'threat_actors', []),
            }
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class ThreatHunterAgent:
    """
    Threat Hunter Agent — orchestrates ThreatHuntingOrchestrator (Phase 15).

    Delegates to ThreatHuntingOrchestrator for proactive hunting,
    hunting plan execution, and finding discovery.
    """

    def __init__(self, threat_hunter: Any = None) -> None:
        self._engine = threat_hunter

    @property
    def agent_type(self) -> str: return "threat_hunter"
    @property
    def name(self) -> str: return "Threat Hunter Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        if not self._engine:
            return {"status": "unavailable", "error": "ThreatHunter not available"}
        try:
            result = self._engine.execute_hunt(
                hunt_type=task.get("hunt_type", "domain"),
                query=task.get("query", ""),
                filters=task.get("filters", {}),
            )
            return {
                "status": "completed",
                "findings": getattr(result, 'results', []),
                "execution_time_ms": getattr(result, 'execution_time_ms', 0),
            }
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class KnowledgeGraphAgent:
    """
    Knowledge Graph Agent — orchestrates CyberKnowledgeGraph (Phase 15).

    Delegates to CyberKnowledgeGraph for entity resolution,
    relationship discovery, and subgraph queries.
    """

    def __init__(self, knowledge_graph: Any = None) -> None:
        self._engine = knowledge_graph

    @property
    def agent_type(self) -> str: return "knowledge_graph"
    @property
    def name(self) -> str: return "Knowledge Graph Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        if not self._engine:
            return {"status": "unavailable", "error": "KnowledgeGraph not available"}
        try:
            if task.get("query_type") == "subgraph":
                result = self._engine.query_subgraph(
                    center_entity=task.get("entity", ""),
                    depth=task.get("depth", 2),
                )
            elif task.get("query_type") == "entity":
                result = self._engine.resolve_entity(
                    entity_type=task.get("entity_type", ""),
                    entity_value=task.get("entity_value", ""),
                )
            else:
                result = self._engine.get_relationships(
                    entity_id=task.get("entity_id", ""),
                )
            return {"status": "completed", "result": result}
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class RiskAgent:
    """
    Risk Agent — assesses risk using PriorityEngine and ConfidenceCalibrator (Phase 16).

    Delegates to existing priority and confidence engines for risk assessment.
    """

    def __init__(self, priority_engine: Any = None, confidence_calibrator: Any = None) -> None:
        self._priority_engine = priority_engine
        self._confidence_calibrator = confidence_calibrator

    @property
    def agent_type(self) -> str: return "risk_agent"
    @property
    def name(self) -> str: return "Risk Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        context = task.get("context", {})
        priority_scores = None
        confidence = 0.5
        if self._priority_engine:
            priority_scores = self._priority_engine.calculate(context)
        if self._confidence_calibrator:
            confidence = self._confidence_calibrator.calibrate(context).overall_confidence
        return {
            "status": "completed",
            "risk_score": context.get("risk_score", 0),
            "global_priority": priority_scores.global_priority if priority_scores else 0,
            "confidence": confidence,
        }


class PredictionAgent:
    """
    Prediction Agent — orchestrates prediction engines (Phase 15).

    Delegates to existing prediction engines for attack, risk, and IOC prediction.
    """

    def __init__(self, prediction_engines: Optional[Dict[str, Any]] = None) -> None:
        self._engines = prediction_engines or {}

    @property
    def agent_type(self) -> str: return "prediction_agent"
    @property
    def name(self) -> str: return "Prediction Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        pred_type = task.get("prediction_type", "attack")
        engine = self._engines.get(pred_type)
        if not engine:
            return {"status": "unavailable", "error": f"Prediction engine '{pred_type}' not available"}
        try:
            result = engine.predict(context=task.get("context", {}))
            return {"status": "completed", "predictions": result}
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class SOARAgent:
    """
    SOAR Agent — orchestrates AutonomousResponseEngine (Phase 12.4).

    Delegates to existing response engine for action planning,
    validation, approval, execution, and rollback.
    """

    def __init__(self, response_engine: Any = None) -> None:
        self._engine = response_engine

    @property
    def agent_type(self) -> str: return "soar_agent"
    @property
    def name(self) -> str: return "SOAR Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        if not self._engine:
            return {"status": "unavailable", "error": "ResponseEngine not available"}
        try:
            result = self._engine.execute_plan(
                reasoning_id=task.get("reasoning_id", ""),
                actions=task.get("actions", []),
                context=task.get("context", {}),
            )
            return {
                "status": "completed",
                "execution_id": getattr(result, 'response_id', ''),
                "actions_taken": getattr(result, 'action_count', 0),
            }
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class ExecutiveAdvisorAgent:
    """
    Executive Advisor Agent — generates executive reports and summaries.

    Delegates to existing reporting engines and AI assistant for
    executive-level threat intelligence summaries.
    """

    def __init__(self, reporting_engine: Any = None, ai_assistant: Any = None) -> None:
        self._reporting = reporting_engine
        self._assistant = ai_assistant

    @property
    def agent_type(self) -> str: return "executive_advisor"
    @property
    def name(self) -> str: return "Executive Advisor Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        report_type = task.get("report_type", "executive")
        if report_type == "executive" and self._assistant:
            try:
                result = self._assistant.generate_executive_summary(
                    active_threat_actors=task.get("active_threat_actors", 0),
                    active_campaigns=task.get("active_campaigns", 0),
                )
                return {"status": "completed", "report": getattr(result, 'to_dict', lambda: {})()}
            except Exception as e:
                return {"status": "failed", "error": str(e)}
        return {"status": "completed", "report": {"message": "No report generated"}}


class GovernanceAgent:
    """
    Governance Agent — records and verifies autonomous actions.

    Delegates to Governance engine (Phase 16) for immutable audit trail.
    """

    def __init__(self, governance: Any = None) -> None:
        self._governance = governance

    @property
    def agent_type(self) -> str: return "governance_agent"
    @property
    def name(self) -> str: return "Governance Agent"

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        if not self._governance:
            return {"status": "unavailable", "error": "Governance not available"}
        try:
            record = self._governance.record_action(
                decision=task.get("decision"),
                initiator=task.get("initiator", "multi_agent"),
                initiator_type=task.get("initiator_type", "automated"),
            )
            return {
                "status": "completed",
                "governance_id": record.record_id if hasattr(record, 'record_id') else "",
                "integrity_hash": record.integrity_hash if hasattr(record, 'integrity_hash') else "",
            }
        except Exception as e:
            return {"status": "failed", "error": str(e)}


class MultiAgentOrchestrator:
    """
    Multi-Agent Orchestrator — the top-level coordinator for all specialized agents.

    Integrates with the SOC Brain (Phase 16) which serves as the COMMANDER.
    This orchestrator provides the worker agents that the Brain delegates to.
    """

    def __init__(
        self,
        investigation_engine: Any = None,
        reasoning_engine: Any = None,
        campaign_engine: Any = None,
        threat_hunter: Any = None,
        knowledge_graph: Any = None,
        priority_engine: Any = None,
        confidence_calibrator: Any = None,
        response_engine: Any = None,
        reporting_engine: Any = None,
        ai_assistant: Any = None,
        governance: Any = None,
    ) -> None:
        # Initialize all specialized agents
        self.investigator = InvestigatorAgent(investigation_engine)
        self.reasoner = ReasoningAgent(reasoning_engine)
        self.campaign_agent = CampaignAgent(campaign_engine)
        self.threat_hunter = ThreatHunterAgent(threat_hunter)
        self.knowledge_agent = KnowledgeGraphAgent(knowledge_graph)
        self.risk_agent = RiskAgent(priority_engine, confidence_calibrator)
        self.prediction_agent = PredictionAgent()
        self.soar_agent = SOARAgent(response_engine)
        self.executive_advisor = ExecutiveAdvisorAgent(reporting_engine, ai_assistant)
        self.governance_agent = GovernanceAgent(governance)

        self._agents = {
            "investigator": self.investigator,
            "reasoning_agent": self.reasoner,
            "campaign_agent": self.campaign_agent,
            "threat_hunter": self.threat_hunter,
            "knowledge_graph": self.knowledge_agent,
            "risk_agent": self.risk_agent,
            "prediction_agent": self.prediction_agent,
            "soar_agent": self.soar_agent,
            "executive_advisor": self.executive_advisor,
            "governance_agent": self.governance_agent,
        }

        logger.info("MultiAgentOrchestrator initialized with %d agents", len(self._agents))

    def get_agent(self, agent_type: str):
        return self._agents.get(agent_type)

    def get_all_agents(self):
        return dict(self._agents)
