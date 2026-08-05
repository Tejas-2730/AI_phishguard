"""
PhishGuard AI – Business Impact Analyzer
==========================================
Phase 13: Estimates the business impact of an incident across multiple
dimensions: financial, operational, regulatory, compliance, customer,
and reputation. Provides overall severity, priority, and recovery
complexity.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    BusinessImpact,
    ImpactSeverity,
    RecoveryComplexity,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCauseType,
)

logger = logging.getLogger(__name__)

# ── Impact templates by root cause ───────────────────────────────

ROOT_CAUSE_IMPACT: Dict[RootCauseType, Dict[str, Any]] = {
    RootCauseType.PHISHING_CAMPAIGN: {
        "financial": {"low": 50000, "high": 500000, "desc": "Incident response, user downtime, potential credential theft"},
        "operational": {"severity": "high", "systems": ["Email", "Identity Management"], "downtime": 8},
        "regulatory": {"severity": "medium", "regulations": ["GDPR", "CCPA"], "fines_low": 10000, "fines_high": 200000},
        "customer": {"severity": "medium", "customers": 500, "records": 1000},
        "reputation": {"severity": "medium", "risk": "Potential negative press if customer data compromised"},
        "recovery": "medium",
    },
    RootCauseType.MALWARE_INFRASTRUCTURE: {
        "financial": {"low": 100000, "high": 1000000, "desc": "Incident response, forensic investigation, system cleanup"},
        "operational": {"severity": "medium", "systems": ["Network Infrastructure", "Endpoints"], "downtime": 4},
        "regulatory": {"severity": "medium", "regulations": ["GDPR", "PCI-DSS"], "fines_low": 50000, "fines_high": 500000},
        "customer": {"severity": "low", "customers": 0, "records": 0},
        "reputation": {"severity": "medium", "risk": "Potential disclosure of security gaps"},
        "recovery": "high",
    },
    RootCauseType.CREDENTIAL_THEFT: {
        "financial": {"low": 100000, "high": 1000000, "desc": "Account remediation, access review, potential data breach costs"},
        "operational": {"severity": "high", "systems": ["Identity Provider", "All connected systems"], "downtime": 12},
        "regulatory": {"severity": "high", "regulations": ["GDPR", "CCPA", "SOX"], "fines_low": 100000, "fines_high": 2000000},
        "customer": {"severity": "high", "customers": 1000, "records": 5000},
        "reputation": {"severity": "high", "risk": "High risk of negative press and customer churn"},
        "recovery": "high",
    },
    RootCauseType.FAKE_WEBSITE: {
        "financial": {"low": 10000, "high": 200000, "desc": "Takedown costs, user notification, potential fraud losses"},
        "operational": {"severity": "low", "systems": ["DNS", "Web"], "downtime": 2},
        "regulatory": {"severity": "medium", "regulations": ["GDPR"], "fines_low": 5000, "fines_high": 100000},
        "customer": {"severity": "high", "customers": 2000, "records": 500},
        "reputation": {"severity": "high", "risk": "Brand confusion and customer distrust"},
        "recovery": "medium",
    },
    RootCauseType.BRAND_IMPERSONATION: {
        "financial": {"low": 50000, "high": 500000, "desc": "Brand protection, legal fees, customer notification"},
        "operational": {"severity": "low", "systems": ["Brand Monitoring", "DNS"], "downtime": 2},
        "regulatory": {"severity": "low", "regulations": [], "fines_low": 0, "fines_high": 50000},
        "customer": {"severity": "high", "customers": 5000, "records": 2000},
        "reputation": {"severity": "high", "risk": "Significant brand reputation damage and customer trust erosion"},
        "recovery": "medium",
    },
    RootCauseType.MALICIOUS_HOSTING: {
        "financial": {"low": 5000, "high": 50000, "desc": "Abuse reporting, IP block maintenance"},
        "operational": {"severity": "low", "systems": ["Network Security"], "downtime": 1},
        "regulatory": {"severity": "low", "regulations": [], "fines_low": 0, "fines_high": 0},
        "customer": {"severity": "low", "customers": 0, "records": 0},
        "reputation": {"severity": "low", "risk": "Limited — no direct customer impact"},
        "recovery": "low",
    },
    RootCauseType.DATA_EXFILTRATION: {
        "financial": {"low": 500000, "high": 5000000, "desc": "Breach notification, legal fees, regulatory fines, PR, customer churn"},
        "operational": {"severity": "critical", "systems": ["Data Storage", "File Servers", "Database Systems"], "downtime": 48},
        "regulatory": {"severity": "critical", "regulations": ["GDPR", "CCPA", "PCI-DSS", "SOX", "HIPAA"], "fines_low": 500000, "fines_high": 20000000},
        "customer": {"severity": "critical", "customers": 10000, "records": 100000},
        "reputation": {"severity": "critical", "risk": "Severe reputational damage, regulatory action, potential business closure"},
        "recovery": "extreme",
    },
    RootCauseType.RECONNAISSANCE: {
        "financial": {"low": 5000, "high": 50000, "desc": "Monitoring costs, attack surface review"},
        "operational": {"severity": "low", "systems": ["Public-facing Infrastructure"], "downtime": 0},
        "regulatory": {"severity": "none", "regulations": [], "fines_low": 0, "fines_high": 0},
        "customer": {"severity": "none", "customers": 0, "records": 0},
        "reputation": {"severity": "low", "risk": "Minimal — reconnaissance alone does not indicate breach"},
        "recovery": "low",
    },
    RootCauseType.UNKNOWN: {
        "financial": {"low": 10000, "high": 100000, "desc": "Investigation costs, monitoring"},
        "operational": {"severity": "medium", "systems": ["Unknown"], "downtime": 2},
        "regulatory": {"severity": "low", "regulations": [], "fines_low": 0, "fines_high": 0},
        "customer": {"severity": "low", "customers": 0, "records": 0},
        "reputation": {"severity": "low", "risk": "Uncertain — requires further investigation"},
        "recovery": "medium",
    },
}

# ── Severity mapping ─────────────────────────────────────────────

SEVERITY_MAP: Dict[str, ImpactSeverity] = {
    "none": ImpactSeverity.NONE,
    "low": ImpactSeverity.LOW,
    "medium": ImpactSeverity.MEDIUM,
    "high": ImpactSeverity.HIGH,
    "critical": ImpactSeverity.CRITICAL,
}

RECOVERY_MAP: Dict[str, RecoveryComplexity] = {
    "trivial": RecoveryComplexity.TRIVIAL,
    "low": RecoveryComplexity.LOW,
    "medium": RecoveryComplexity.MEDIUM,
    "high": RecoveryComplexity.HIGH,
    "extreme": RecoveryComplexity.EXTREME,
}


class BusinessImpactAnalyzer:
    """
    Business Impact Analyzer — estimates incident impact across 6 dimensions.

    Dimensions:
      - Financial: Estimated loss range
      - Operational: Systems affected, downtime
      - Regulatory: Regulations triggered, potential fines
      - Compliance: Requirements affected
      - Customer: Customers and records affected
      - Reputation: Public relations risk

    Uses root cause-specific templates adjusted by risk score.
    """

    def __init__(self) -> None:
        logger.info("BusinessImpactAnalyzer initialized")

    def analyze(
        self,
        report: InvestigationReport,
    ) -> BusinessImpact:
        """
        Analyze the business impact of an incident.

        Args:
            report: Completed InvestigationReport

        Returns:
            BusinessImpact with all impact dimensions
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN
        template = ROOT_CAUSE_IMPACT.get(rc_type, ROOT_CAUSE_IMPACT[RootCauseType.UNKNOWN])

        # Scale by risk score
        risk_multiplier = report.risk_score / 100.0

        # 1. Financial impact
        fin = template["financial"]
        financial_impact = {
            "estimated_loss_low": int(fin["low"] * risk_multiplier),
            "estimated_loss_high": int(fin["high"] * risk_multiplier),
            "currency": "USD",
            "description": fin["desc"],
            "confidence": report.confidence * 0.7,
        }

        # 2. Operational impact
        ops = template["operational"]
        operational_impact = {
            "severity": ops["severity"],
            "description": f"Potential disruption to {', '.join(ops['systems'])} systems",
            "systems_affected": ops["systems"],
            "estimated_downtime_hours": int(ops["downtime"] * risk_multiplier),
        }

        # 3. Regulatory impact
        reg = template["regulatory"]
        regulatory_impact = {
            "severity": reg["severity"],
            "description": f"Potential regulatory implications: {', '.join(reg['regulations'])}" if reg["regulations"] else "No immediate regulatory impact identified",
            "regulations": reg["regulations"],
            "potential_fines_low": int(reg["fines_low"] * risk_multiplier),
            "potential_fines_high": int(reg["fines_high"] * risk_multiplier),
        }

        # 4. Compliance impact
        compliance_impact = {
            "severity": reg["severity"],
            "description": f"Compliance requirements that may be affected: {', '.join(reg['regulations'])}" if reg["regulations"] else "No compliance impact identified",
            "requirements_affected": reg["regulations"],
        }

        # 5. Customer impact
        cust = template["customer"]
        customer_impact = {
            "severity": cust["severity"],
            "description": f"Approximately {int(cust['customers'] * risk_multiplier)} customers potentially affected" if cust["customers"] > 0 else "No direct customer impact identified",
            "customers_affected": int(cust["customers"] * risk_multiplier),
            "data_records_affected": int(cust["records"] * risk_multiplier),
        }

        # 6. Reputation impact
        rep = template["reputation"]
        reputation_impact = {
            "severity": rep["severity"],
            "description": rep["risk"],
            "public_relations_risk": rep["risk"],
        }

        # 7. Overall severity
        severity_scores = []
        for impact_key in ["severity"]:
            for s in [operational_impact["severity"], regulatory_impact["severity"],
                      customer_impact["severity"], reputation_impact["severity"]]:
                severity_order = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
                severity_scores.append(severity_order.get(s, 0))

        max_severity_score = max(severity_scores) if severity_scores else 0
        severity_levels = ["none", "low", "medium", "high", "critical"]
        overall_severity = SEVERITY_MAP.get(severity_levels[max_severity_score], ImpactSeverity.MEDIUM)

        # 8. Recovery complexity
        recovery_complexity = RECOVERY_MAP.get(template["recovery"], RecoveryComplexity.MEDIUM)

        # 9. Overall priority
        priority_levels = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "none"}
        overall_priority = priority_levels.get(max_severity_score, "medium")

        # 10. Build reasoning
        reasoning_parts = []
        if financial_impact["estimated_loss_low"] > 0:
            reasoning_parts.append(
                f"Estimated financial impact: ${financial_impact['estimated_loss_low']:,} - ${financial_impact['estimated_loss_high']:,}"
            )
        if operational_impact["severity"] not in ("none", "low"):
            reasoning_parts.append(f"Operational impact: {operational_impact['severity']}")
        if regulatory_impact["regulations"]:
            reasoning_parts.append(f"Regulatory exposure: {', '.join(regulatory_impact['regulations'])}")
        reasoning = "; ".join(reasoning_parts) if reasoning_parts else "Limited data for business impact assessment"

        return BusinessImpact(
            investigation_id=report.investigation_id,
            financial_impact=financial_impact,
            operational_impact=operational_impact,
            regulatory_impact=regulatory_impact,
            compliance_impact=compliance_impact,
            customer_impact=customer_impact,
            reputation_impact=reputation_impact,
            overall_severity=overall_severity,
            overall_priority=overall_priority,
            recovery_complexity=recovery_complexity,
            reasoning=reasoning,
            confidence=report.confidence * 0.8,
        )
