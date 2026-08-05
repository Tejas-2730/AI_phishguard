"""
PhishGuard AI – Multi-Agent Context Manager
==============================================
Phase 17: Deliver only relevant context to each agent.
Limit token usage, remove duplicated context, cache reusable context.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Set
from src.services.enterprise_soc.multi_agent.shared_memory import SharedMemory, SharedContext

logger = logging.getLogger(__name__)


class ContextManager:
    """
    Context Manager — delivers only relevant context to each agent.

    Optimizes context delivery by:
      - Filtering to agent-relevant context only
      - Removing duplicated information
      - Caching reusable context
      - Managing token budgets
    """

    def __init__(self, shared_memory: Optional[SharedMemory] = None) -> None:
        self.shared_memory = shared_memory or SharedMemory()
        self._context_cache: Dict[str, Dict[str, Any]] = {}
        self._token_budget: int = 4000  # Default token limit per context delivery
        logger.info("ContextManager initialized")

    def prepare_context(
        self,
        agent_type: str,
        primary_context: Dict[str, Any],
        additional_context_ids: Optional[List[str]] = None,
        token_budget: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Prepare context for a specific agent type.

        Args:
            agent_type: Type of agent that will receive this context
            primary_context: The main context data
            additional_context_ids: Additional context IDs from shared memory
            token_budget: Maximum tokens to use

        Returns:
            Filtered, deduplicated context suitable for the agent
        """
        budget = token_budget or self._token_budget
        context = dict(primary_context)

        # Add shared context
        if additional_context_ids:
            for cid in additional_context_ids:
                shared = self.shared_memory.get(cid)
                if shared:
                    agent_context = self._filter_for_agent(agent_type, shared.data)
                    context.update(agent_context)

        # Remove duplicate and redundant information
        context = self._deduplicate(context)

        # Trim to fit token budget
        context = self._trim_to_budget(context, budget)

        # Cache for reuse
        cache_key = f"{agent_type}:{hash(json.dumps(context, default=str))}"
        self._context_cache[cache_key] = context

        # Limit cache size
        if len(self._context_cache) > 200:
            oldest = min(self._context_cache.keys(), key=lambda k: list(self._context_cache.keys()).index(k))
            del self._context_cache[oldest]

        return context

    def _filter_for_agent(self, agent_type: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Filter context to only what's relevant for a given agent type."""
        relevant_keys: Dict[str, Set[str]] = {
            "investigator": {"domain", "iocs", "evidence", "risk_score", "severity", "alerts", "findings"},
            "reasoning_agent": {"findings", "evidence", "attack_patterns", "mitre_techniques", "reasoning"},
            "campaign_agent": {"campaigns", "threat_actors", "infrastructure", "iocs", "correlations"},
            "threat_hunter": {"domains", "infrastructure", "iocs", "patterns", "indicators"},
            "knowledge_graph": {"entities", "relationships", "nodes", "edges", "subgraph"},
            "risk_agent": {"risk_score", "severity", "business_impact", "blast_radius", "criticality"},
            "prediction_agent": {"predictions", "trends", "patterns", "historical_data"},
            "soar_agent": {"actions", "playbooks", "responses", "approvals", "connectors"},
            "executive_advisor": {"summary", "metrics", "recommendations", "findings", "impact"},
            "governance_agent": {"decisions", "policies", "audit", "actions", "compliance"},
        }

        keys = relevant_keys.get(agent_type, set(context.keys()))
        return {k: v for k, v in context.items() if k in keys or k.startswith("_")}

    def _deduplicate(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Remove duplicated information from context."""
        seen_values: Set[str] = set()
        deduped: Dict[str, Any] = {}

        for key, value in context.items():
            str_val = str(value)
            if str_val not in seen_values or len(str_val) < 50:
                deduped[key] = value
                if len(str_val) < 200:
                    seen_values.add(str_val)

        return deduped

    def _trim_to_budget(self, context: Dict[str, Any], budget: int) -> Dict[str, Any]:
        """Trim context to fit within token budget."""
        estimated_tokens = sum(len(str(v)) for v in context.values()) // 4
        if estimated_tokens <= budget:
            return context

        # Priority order: keep most important fields
        priority_keys = [
            "decision_type", "risk_score", "severity", "confidence", "priority",
            "domain", "source_type", "source_id", "iocs", "evidence",
            "findings", "summary", "recommendation", "reasoning",
        ]

        trimmed: Dict[str, Any] = {}
        for key in priority_keys:
            if key in context:
                trimmed[key] = context[key]

        # Add remaining keys if space allows
        remaining_tokens = budget - sum(len(str(v)) for v in trimmed.values()) // 4
        for key, value in context.items():
            if key not in trimmed:
                token_cost = len(str(value)) // 4
                if token_cost <= remaining_tokens:
                    trimmed[key] = value
                    remaining_tokens -= token_cost

        return trimmed

    def get_cached_context(self, cache_key: str) -> Optional[Dict[str, Any]]:
        return self._context_cache.get(cache_key)

    def get_stats(self) -> Dict[str, Any]:
        return {"cache_size": len(self._context_cache), "token_budget": self._token_budget}
