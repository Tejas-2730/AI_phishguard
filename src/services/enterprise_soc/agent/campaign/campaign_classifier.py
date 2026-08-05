"""
PhishGuard AI – Campaign Classifier
=====================================
Phase 14: Identifies repeated attack patterns across incidents.

Detects repeated: MITRE techniques, kill chain stages, execution patterns,
malware families, persistence methods, privilege escalation, credential theft,
discovery, lateral movement, exfiltration, and impact methods.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from collections import Counter, defaultdict

logger = logging.getLogger(__name__)


class CampaignClassifier:
    """
    Campaign Classifier — identifies shared TTPs across incidents.

    Reuses AttackChain data from AI Analyst reports to detect
    repeated MITRE ATT&CK techniques and tactics.
    """

    def __init__(self) -> None:
        logger.info("CampaignClassifier initialized")

    def classify_reports(
        self,
        reports: List[Any],
        min_overlap: int = 1,
    ) -> Dict[str, Any]:
        """
        Classify shared TTPs across reports.

        Args:
            reports: List of AnalystReport objects
            min_overlap: Minimum times a TTP must appear

        Returns:
            Dict with shared TTPs, root cause distribution, and pattern scores
        """
        # Track TTP frequencies
        technique_counter: Counter = Counter()
        tactic_counter: Counter = Counter()
        root_cause_counter: Counter = Counter()
        initial_access_counter: Counter = Counter()
        attacker_goal_counter: Counter = Counter()

        report_ttps: Dict[str, Dict[str, Any]] = {}

        for report in reports:
            rid = self._get_report_id(report)
            ac = getattr(report, 'attack_chain', None)
            if not ac:
                continue

            techniques = []
            tactics = []
            for stage in getattr(ac, 'stages', []):
                if getattr(stage, 'is_observed', False):
                    tactic = getattr(stage, 'mitre_tactic', '')
                    if tactic:
                        tactic_counter[tactic] += 1
                        tactics.append(tactic)

                    for technique in getattr(stage, 'techniques', []):
                        tech_name = technique.get("technique_name", "")
                        tech_id = technique.get("technique_id", "")
                        if tech_name:
                            technique_counter[tech_name] += 1
                            techniques.append(tech_name)

            # Root cause
            rc = getattr(report, 'root_cause_summary', '')
            if rc:
                root_cause_counter[rc] += 1

            # Initial access
            iva = getattr(ac, 'initial_access_vector', '')
            if iva:
                initial_access_counter[iva] += 1

            # Attacker goal
            goal = getattr(ac, 'attacker_goal', '')
            if goal:
                attacker_goal_counter[goal] += 1

            report_ttps[rid] = {
                "techniques": techniques,
                "tactics": tactics,
                "root_cause": rc,
                "initial_access": iva,
                "attacker_goal": goal,
            }

        # Find shared patterns
        shared_techniques = {
            k: v for k, v in technique_counter.items() if v >= min_overlap
        }
        shared_tactics = {
            k: v for k, v in tactic_counter.items() if v >= min_overlap
        }
        shared_root_causes = {
            k: v for k, v in root_cause_counter.items() if v >= min_overlap
        }

        # Calculate pattern consistency score
        total_reports = len(reports)
        pattern_consistency = 0.0
        unique_techniques = len(technique_counter)
        if total_reports > 1:
            avg_techniques_per_report = sum(
                len(t.get("techniques", [])) for t in report_ttps.values()
            ) / max(total_reports, 1)
            if unique_techniques > 0 and avg_techniques_per_report > 0:
                pattern_consistency = min(
                    (avg_techniques_per_report * total_reports) /
                    (unique_techniques * 2), 1.0
                )

        return {
            "shared_techniques": [
                {"technique": k, "incident_count": v}
                for k, v in sorted(shared_techniques.items(), key=lambda x: -x[1])[:30]
            ],
            "shared_tactics": [
                {"tactic": k, "incident_count": v}
                for k, v in sorted(shared_tactics.items(), key=lambda x: -x[1])[:15]
            ],
            "root_cause_distribution": [
                {"cause": k, "incident_count": v}
                for k, v in sorted(shared_root_causes.items(), key=lambda x: -x[1])
            ],
            "initial_access_distribution": [
                {"vector": k, "incident_count": v}
                for k, v in sorted(initial_access_counter.items(), key=lambda x: -x[1])
            ],
            "total_reports": total_reports,
            "unique_techniques": unique_techniques,
            "pattern_consistency_score": round(pattern_consistency, 3),
        }

    @staticmethod
    def _get_report_id(report: Any) -> str:
        for attr in ['report_id', 'investigation_id', 'incident_id', 'event_id']:
            val = getattr(report, attr, None)
            if val:
                return val
        return str(id(report))
