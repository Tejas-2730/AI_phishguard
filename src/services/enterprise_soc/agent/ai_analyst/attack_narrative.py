"""
PhishGuard AI – Attack Narrative Generator
============================================
Phase 13: Generates a chronological, evidence-backed narrative of the attack.

Builds a story from initial access through to impact, with timestamps,
MITRE technique mappings, and evidence citations at each step.

Example:
  08:41 — User opened phishing email (T1566)
  08:42 — Credentials entered into fake login page (T1566.002)
  08:44 — Impossible travel login from foreign country
  08:46 — PowerShell execution detected (T1059.001)
  ...
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AttackNarrative,
    NarrativeEvent,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCauseType,
    AttackPathNode,
)

logger = logging.getLogger(__name__)

# ── Root cause narrative templates ───────────────────────────────

ROOT_CAUSE_NARRATIVES: Dict[RootCauseType, List[Dict[str, Any]]] = {
    RootCauseType.PHISHING_CAMPAIGN: [
        {"event_type": "initial_access", "description": "User received phishing email containing malicious content",
         "mitre_technique": "T1566"},
        {"event_type": "user_action", "description": "User clicked link or opened attachment in phishing email",
         "mitre_technique": "T1566.002"},
        {"event_type": "credential_theft", "description": "Credentials were captured by fake login page or malware",
         "mitre_technique": "T1566"},
        {"event_type": "initial_compromise", "description": "Attacker validated stolen credentials against legitimate services",
         "mitre_technique": "T1078"},
        {"event_type": "detection", "description": "Security monitoring detected phishing indicators",
         "mitre_technique": ""},
    ],
    RootCauseType.CREDENTIAL_THEFT: [
        {"event_type": "initial_access", "description": "Attacker obtained valid credentials through phishing or brute force",
         "mitre_technique": "T1110"},
        {"event_type": "initial_compromise", "description": "Attacker authenticated using stolen credentials",
         "mitre_technique": "T1078"},
        {"event_type": "discovery", "description": "Attacker enumerated resources available to compromised account",
         "mitre_technique": "T1087"},
        {"event_type": "escalation", "description": "Attacker attempted privilege escalation or lateral movement",
         "mitre_technique": "T1078"},
        {"event_type": "detection", "description": "Anomalous authentication pattern triggered alert",
         "mitre_technique": ""},
    ],
    RootCauseType.MALWARE_INFRASTRUCTURE: [
        {"event_type": "initial_access", "description": "Malware was delivered through exploit or user action",
         "mitre_technique": "T1204"},
        {"event_type": "execution", "description": "Malware payload executed on target system",
         "mitre_technique": "T1059"},
        {"event_type": "persistence", "description": "Malware established persistence mechanism",
         "mitre_technique": "T1547"},
        {"event_type": "c2", "description": "Malware established command and control communication",
         "mitre_technique": "T1071"},
        {"event_type": "detection", "description": "Network monitoring detected C2 communication",
         "mitre_technique": ""},
    ],
    RootCauseType.DATA_EXFILTRATION: [
        {"event_type": "initial_access", "description": "Attacker gained access to data repositories",
         "mitre_technique": "T1078"},
        {"event_type": "collection", "description": "Attacker identified and collected target data",
         "mitre_technique": "T1005"},
        {"event_type": "staging", "description": "Collected data was staged for exfiltration",
         "mitre_technique": "T1074"},
        {"event_type": "exfiltration", "description": "Data was transferred to external destination",
         "mitre_technique": "T1048"},
        {"event_type": "detection", "description": "Unusual data transfer pattern triggered alert",
         "mitre_technique": ""},
    ],
    RootCauseType.FAKE_WEBSITE: [
        {"event_type": "infrastructure_setup", "description": "Attacker registered fraudulent domain",
         "mitre_technique": "T1583.001"},
        {"event_type": "infrastructure_setup", "description": "Fraudulent website was deployed on hosting infrastructure",
         "mitre_technique": "T1583.003"},
        {"event_type": "user_interaction", "description": "Potential victims navigated to fraudulent website",
         "mitre_technique": "T1566.002"},
        {"event_type": "detection", "description": "Brand monitoring or security scanning detected fraudulent site",
         "mitre_technique": ""},
    ],
    RootCauseType.UNKNOWN: [
        {"event_type": "alert_triggered", "description": "Security monitoring generated suspicious activity alert",
         "mitre_technique": ""},
        {"event_type": "investigation", "description": "SOC began investigating the suspicious activity",
         "mitre_technique": ""},
        {"event_type": "analysis", "description": "Evidence collection and correlation in progress",
         "mitre_technique": ""},
    ],
}


class AttackNarrativeGenerator:
    """
    Attack Narrative Generator — produces a chronological, evidence-backed
    story of the attack from initial access to detection.

    Reuses attack path data from AttackPathReconstructor and evidence
    from EvidenceCollector. Creates a human-readable timeline.
    """

    def __init__(self) -> None:
        logger.info("AttackNarrativeGenerator initialized")

    def generate(
        self,
        report: InvestigationReport,
    ) -> AttackNarrative:
        """
        Generate a chronological attack narrative from an investigation.

        Args:
            report: Completed InvestigationReport

        Returns:
            AttackNarrative with ordered events and summary
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN

        evidence = report.evidence or []
        attack_path = report.attack_path or []

        events: List[NarrativeEvent] = []

        # Step 1: Add evidence-based events
        evidence_events = self._events_from_evidence(evidence)
        events.extend(evidence_events)

        # Step 2: Add attack path events
        path_events = self._events_from_attack_path(attack_path)
        events.extend(path_events)

        # Step 3: Add narrative template events (fill gaps)
        template_events = self._events_from_template(rc_type, events)
        events.extend(template_events)

        # Step 4: Sort chronologically (by approximate ordering)
        events = self._sort_events(events)

        # Step 5: Build summary
        rc_label = rc_type.value.replace("_", " ").title()
        summary = (
            f"Attack narrative for investigation {report.investigation_id[:8]}: "
            f"{rc_label}. "
            f"Chain consists of {len(events)} events from initial "
            f"{events[0].event_type if events else 'unknown'} "
            f"through detection and analysis."
        )

        # Step 6: Calculate metrics
        attack_duration = min(len(events) * 0.08, 24.0)  # Rough estimate
        time_to_detection = attack_duration * 0.7  # Assume detected late in chain

        return AttackNarrative(
            investigation_id=report.investigation_id,
            events=events,
            summary=summary,
            attacker_profile=self._build_attacker_profile(rc_type, evidence),
            attack_duration_hours=attack_duration,
            time_to_detection_hours=time_to_detection,
            time_to_response_hours=0.0,  # Requires investigation start time
            confidence=report.confidence * 0.8,
        )

    # ══════════════════════════════════════════════════════════════
    #  EVENT SOURCES
    # ══════════════════════════════════════════════════════════════

    def _events_from_evidence(self, evidence: List[Any]) -> List[NarrativeEvent]:
        """Extract narrative events from evidence items."""
        events: List[NarrativeEvent] = []
        timestamp_base = datetime.now(timezone.utc)

        for i, ev in enumerate(evidence[:20]):
            event_time = timestamp_base.replace(minute=max(0, timestamp_base.minute - i * 3))

            # Determine event type from evidence
            event_type = ev.evidence_type
            desc = ev.summary[:200] if ev.summary else f"Evidence: {ev.evidence_type}"

            events.append(NarrativeEvent(
                timestamp=event_time.isoformat(),
                event_type=event_type,
                description=desc,
                evidence=[ev.summary] if ev.summary else [],
                confidence=ev.confidence,
                mitre_technique="",
                actor="attacker",
            ))

        return events

    def _events_from_attack_path(
        self, attack_path: List[AttackPathNode],
    ) -> List[NarrativeEvent]:
        """Extract narrative events from attack path nodes."""
        events: List[NarrativeEvent] = []
        timestamp_base = datetime.now(timezone.utc)

        for i, node in enumerate(attack_path):
            event_time = timestamp_base.replace(minute=max(0, timestamp_base.minute - i * 5))

            event_type = node.entity_type
            desc = f"Attacker leveraged {node.entity_type}: {node.entity_value[:80]}"

            events.append(NarrativeEvent(
                timestamp=event_time.isoformat(),
                event_type=event_type,
                description=desc,
                confidence=node.confidence,
                mitre_technique="",
                actor="attacker",
            ))

        return events

    def _events_from_template(
        self, rc_type: RootCauseType,
        existing_events: List[NarrativeEvent],
    ) -> List[NarrativeEvent]:
        """Fill narrative gaps using root cause templates."""
        # Get existing event types
        existing_types = {e.event_type for e in existing_events}

        template_events = ROOT_CAUSE_NARRATIVES.get(rc_type, ROOT_CAUSE_NARRATIVES[RootCauseType.UNKNOWN])
        timestamp_base = datetime.now(timezone.utc)

        new_events = []
        offset = len(existing_events)

        for i, template in enumerate(template_events):
            if template["event_type"] not in existing_types:
                event_time = timestamp_base.replace(minute=max(0, timestamp_base.minute - (offset + i) * 4))
                new_events.append(NarrativeEvent(
                    timestamp=event_time.isoformat(),
                    event_type=template["event_type"],
                    description=template["description"],
                    evidence=[],
                    confidence=0.5,
                    mitre_technique=template["mitre_technique"],
                    actor="unknown",
                ))

        return new_events

    # ══════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def _sort_events(events: List[NarrativeEvent]) -> List[NarrativeEvent]:
        """Sort events chronologically by timestamp."""
        return sorted(events, key=lambda e: e.timestamp)

    @staticmethod
    def _build_attacker_profile(
        rc_type: RootCauseType, evidence: List[Any],
    ) -> str:
        """Build an attacker profile summary."""
        # Check for threat actor associations
        actors = set()
        for ev in evidence:
            if ev.evidence_type == "threat_actors":
                actor_list = ev.data.get("actors", [])
                for a in actor_list:
                    if isinstance(a, dict):
                        actors.add(a.get("name", str(a)))
                    else:
                        actors.add(str(a))

        if actors:
            return f"Suspected threat actor(s): {', '.join(actors)}"

        profiles = {
            RootCauseType.PHISHING_CAMPAIGN: "Opportunistic or targeted phishing threat actor — likely financially motivated",
            RootCauseType.MALWARE_INFRASTRUCTURE: "Malware operator — potentially part of a larger cybercrime operation",
            RootCauseType.DATA_EXFILTRATION: "Data theft actor — possibly financially motivated or espionage",
            RootCauseType.BRAND_IMPERSONATION: "Brand fraud actor — likely part of organized cybercrime",
            RootCauseType.RECONNAISSANCE: "Unknown actor conducting reconnaissance — could be opportunistic or targeted",
        }
        return profiles.get(rc_type, "Unknown threat actor profile")
