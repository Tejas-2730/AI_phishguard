"""
PhishGuard AI – Evidence Weighting
=====================================
Replaces static trust category weights with dynamic, context-aware weighting.

Examples:
  - Government website: WHOIS matters less, SSL matters less, Business matters more
  - Recently registered domain: Domain age weight increases, Popularity decreases
  - E-commerce site: Shopping weight increases, Privacy weight decreases
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    EvidenceType,
)

logger = logging.getLogger(__name__)


class EvidenceWeighting:
    """
    Dynamic evidence weighting engine.

    Analyzes the evidence graph and produces context-appropriate
    weights for each trust category.

    Base weights:
      - Technical: 0.25
      - Business: 0.20
      - Community: 0.20
      - Shopping: 0.15
      - Privacy: 0.10
      - Popularity: 0.05
      - Threat Intelligence: 0.00 (absorbed into Technical)
      - AI Prediction: 0.05
    """

    BASE_WEIGHTS: Dict[str, float] = {
        "technical": 0.25,
        "business": 0.20,
        "community": 0.20,
        "shopping": 0.15,
        "privacy": 0.10,
        "popularity": 0.05,
        "threat_intelligence": 0.00,
        "ai_prediction": 0.05,
    }

    def compute_weights(self, graph: EvidenceGraph) -> Dict[str, float]:
        """
        Compute dynamic weights for all trust categories based on evidence.

        Args:
            graph: The evidence graph to analyze

        Returns:
            Dict mapping category -> adjusted weight (0.0 - 1.0, sums to 1.0)
        """
        weights = dict(self.BASE_WEIGHTS)
        context = self._analyze_context(graph)

        # Apply context-based adjustments
        weights = self._apply_government_rules(weights, context)
        weights = self._apply_new_domain_rules(weights, context)
        weights = self._apply_ecommerce_rules(weights, context)
        weights = self._apply_phishing_rules(weights, context)
        weights = self._apply_high_popularity_rules(weights, context)

        # Normalize weights to sum to 1.0
        total = sum(weights.values())
        if total > 0:
            weights = {k: v / total for k, v in weights.items()}

        return weights

    def _analyze_context(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """Analyze the evidence graph to determine context."""
        context: Dict[str, Any] = {
            "is_government": False,
            "is_ecommerce": False,
            "is_new_domain": False,
            "is_high_popularity": False,
            "has_phishing_signals": False,
            "domain_age_days": None,
            "categories_detected": [],
        }

        # Check WHOIS nodes for domain age
        for node in graph.get_nodes_by_type(EvidenceType.WHOIS):
            if isinstance(node.metadata, dict):
                age = node.metadata.get("domain_age_days") or node.metadata.get("age_days")
                if age is not None:
                    context["domain_age_days"] = age
                    context["is_new_domain"] = age < 90

        # Check business nodes for government/e-commerce
        for node in graph.get_nodes_by_type(EvidenceType.BUSINESS):
            if isinstance(node.metadata, dict):
                if node.metadata.get("is_government"):
                    context["is_government"] = True
                if node.metadata.get("is_ecommerce"):
                    context["is_ecommerce"] = True

        # Check popularity
        for node in graph.get_nodes_by_type(EvidenceType.POPULARITY):
            if node.severity == "positive" and node.confidence > 0.8:
                context["is_high_popularity"] = True

        # Check threat intel
        for node in graph.get_nodes_by_type(EvidenceType.THREAT_INTEL):
            if node.severity == "negative":
                context["has_phishing_signals"] = True

        # Check categories
        for node in graph.nodes.values():
            if node.category:
                context["categories_detected"].append(node.category)

        return context

    @staticmethod
    def _apply_government_rules(weights: Dict[str, float], context: Dict[str, Any]) -> Dict[str, float]:
        """For government websites: WHOIS/SSL matter less, Business matters more."""
        if context.get("is_government"):
            weights["business"] += 0.10
            weights["technical"] -= 0.05
            weights["popularity"] -= 0.02
        return weights

    @staticmethod
    def _apply_new_domain_rules(weights: Dict[str, float], context: Dict[str, Any]) -> Dict[str, float]:
        """For new domains: age/WHOIS weight increases, popularity decreases."""
        if context.get("is_new_domain"):
            weights["technical"] += 0.05  # Domain age is in technical
            weights["popularity"] -= 0.03
        return weights

    @staticmethod
    def _apply_ecommerce_rules(weights: Dict[str, float], context: Dict[str, Any]) -> Dict[str, float]:
        """For e-commerce sites: shopping weight increases, privacy decreases."""
        if context.get("is_ecommerce"):
            weights["shopping"] += 0.08
            weights["privacy"] -= 0.03
        return weights

    @staticmethod
    def _apply_phishing_rules(weights: Dict[str, float], context: Dict[str, Any]) -> Dict[str, float]:
        """When phishing signals present: threat intel weight increases."""
        if context.get("has_phishing_signals"):
            weights["threat_intelligence"] = 0.15
            weights["technical"] -= 0.05
            weights["business"] -= 0.05
            weights["popularity"] -= 0.05
        return weights

    @staticmethod
    def _apply_high_popularity_rules(weights: Dict[str, float], context: Dict[str, Any]) -> Dict[str, float]:
        """For highly popular sites: popularity weight increases."""
        if context.get("is_high_popularity") and not context.get("is_new_domain"):
            weights["popularity"] += 0.05
            weights["technical"] -= 0.02
            weights["business"] -= 0.03
        return weights
