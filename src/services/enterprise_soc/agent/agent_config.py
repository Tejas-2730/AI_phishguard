"""
PhishGuard AI – Autonomous SOC Agent Configuration
====================================================
Phase 12.1: Configuration constants and thresholds for the agent.

Centralizes all tunable parameters for the triage rules,
memory limits, and event types the agent listens to.
"""

from __future__ import annotations

from typing import List

# ── Triage Thresholds ─────────────────────────────────────────────

# Risk score thresholds for priority assignment
RISK_CRITICAL_THRESHOLD: float = 90.0
RISK_HIGH_THRESHOLD: float = 70.0
RISK_MEDIUM_THRESHOLD: float = 40.0

# Confidence thresholds
CONFIDENCE_HIGH: float = 0.85
CONFIDENCE_MEDIUM: float = 0.65
CONFIDENCE_LOW: float = 0.40

# ── Agent Configuration ───────────────────────────────────────────

# Agent name
AGENT_NAME: str = "autonomous-soc-analyst"

# Agent version
AGENT_VERSION: str = "0.1.0"

# ── Event Types the Agent Listens To ──────────────────────────────

SUPPORTED_EVENT_TYPES: List[str] = [
    "ioc.created",
    "alert.generated",
    "case.created",
    "scan.processed",
]

# ── Memory Configuration ──────────────────────────────────────────

# Maximum number of recent decisions to keep in memory
MAX_RECENT_DECISIONS: int = 500

# Maximum number of recent investigations to track
MAX_RECENT_INVESTIGATIONS: int = 100

# Entity context retention (number of entities)
MAX_ENTITY_CONTEXT: int = 200

# ── IOC Severity Risk Mapping ─────────────────────────────────────

IOC_SEVERITY_RISK_MAP: dict = {
    "critical": 95.0,
    "high": 80.0,
    "medium": 55.0,
    "low": 25.0,
}

# ── Alert Priority Risk Mapping ───────────────────────────────────

ALERT_PRIORITY_RISK_MAP: dict = {
    "critical": 95.0,
    "high": 80.0,
    "medium": 55.0,
    "low": 25.0,
}
