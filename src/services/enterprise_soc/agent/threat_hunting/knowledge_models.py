"""
PhishGuard AI – Cyber Knowledge Graph Models
==============================================
Phase 15: SOC-wide knowledge graph entity and relationship models.

Extends the existing KnowledgeGraphEngine with SOC-specific entity types,
relationships, and metadata for threat actors, campaigns, incidents,
endpoints, identities, cloud resources, and Kubernetes objects.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


# ── SOC Entity Types ────────────────────────────────────────────────────────

class SOCKnowledgeType(str, Enum):
    """Extended entity types for the SOC Cyber Knowledge Graph."""
    # Threat Actors & Campaigns
    THREAT_ACTOR = "threat_actor"
    CAMPAIGN = "campaign"
    CAMPAIGN_GROUP = "campaign_group"

    # Incidents & Cases
    INCIDENT = "incident"
    CASE = "case"
    ALERT = "alert"
    INVESTIGATION = "investigation"

    # Network Infrastructure
    DOMAIN = "domain"
    URL = "url"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    ASN = "asn"
    CERTIFICATE = "certificate"
    WHOIS = "whois"
    REGISTRAR = "registrar"
    HOSTING_PROVIDER = "hosting_provider"
    CIDR = "cidr"
    DNS_RECORD = "dns_record"
    NAME_SERVER = "name_server"

    # Endpoints & Devices
    ENDPOINT = "endpoint"
    SERVER = "server"
    WORKSTATION = "workstation"
    MOBILE_DEVICE = "mobile_device"
    NETWORK_DEVICE = "network_device"
    CONTAINER = "container"
    CONTAINER_IMAGE = "container_image"

    # Identities
    USER = "user"
    SERVICE_ACCOUNT = "service_account"
    CLOUD_ACCOUNT = "cloud_account"
    API_KEY = "api_key"
    CERTIFICATE_IDENTITY = "certificate_identity"

    # Cloud Resources
    CLOUD_RESOURCE = "cloud_resource"
    CLOUD_INSTANCE = "cloud_instance"
    CLOUD_FUNCTION = "cloud_function"
    CLOUD_BUCKET = "cloud_bucket"
    CLOUD_NETWORK = "cloud_network"
    CLOUD_SECURITY_GROUP = "cloud_security_group"

    # Kubernetes
    K8S_CLUSTER = "k8s_cluster"
    K8S_NAMESPACE = "k8s_namespace"
    K8S_POD = "k8s_pod"
    K8S_SERVICE = "k8s_service"
    K8S_DEPLOYMENT = "k8s_deployment"
    K8S_ROLE = "k8s_role"
    K8S_SECRET = "k8s_secret"

    # Malware & Tools
    MALWARE = "malware"
    MALWARE_FAMILY = "malware_family"
    TOOLSET = "toolset"
    EXPLOIT = "exploit"
    PAYLOAD = "payload"

    # MITRE ATT&CK
    MITRE_TECHNIQUE = "mitre_technique"
    MITRE_TACTIC = "mitre_tactic"
    MITRE_GROUP = "mitre_group"
    MITRE_SOFTWARE = "mitre_software"

    # Playbooks & Responses
    PLAYBOOK = "playbook"
    RESPONSE_ACTION = "response_action"
    RECOMMENDATION = "recommendation"
    AUTOMATION = "automation"

    # Organizations
    ORGANIZATION = "organization"
    BUSINESS_UNIT = "business_unit"
    DEPARTMENT = "department"
    VENDOR = "vendor"
    PARTNER = "partner"

    # Observables
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    JA3 = "ja3"
    JA4 = "ja4"
    USER_AGENT = "user_agent"
    MUTEX = "mutex"
    PROCESS = "process"
    REGISTRY_KEY = "registry_key"
    EMAIL_ADDRESS = "email_address"
    PHONE_NUMBER = "phone_number"

    # Threat Intel
    THREAT_INTEL_REPORT = "threat_intel_report"
    FEED = "feed"
    TLP_MARKING = "tlp_marking"

    # Geographical
    COUNTRY = "country"
    CITY = "city"
    ISP = "isp"

    # Vulnerability
    CVE = "cve"
    VULNERABILITY = "vulnerability"
    EXPLOIT_KIT = "exploit_kit"


class SOCKnowledgeRelation(str, Enum):
    """Extended relationship types for the SOC Cyber Knowledge Graph."""
    # Threat Actor Relationships
    ATTRIBUTED_TO = "attributed_to"
    ASSOCIATED_WITH = "associated_with"
    PART_OF_GROUP = "part_of_group"
    USED_BY = "used_by"

    # Campaign Relationships
    PART_OF_CAMPAIGN = "part_of_campaign"
    RELATED_CAMPAIGN = "related_campaign"
    EVOLVED_FROM = "evolved_from"

    # Incident Relationships
    TRIGGERED = "triggered"
    INVESTIGATED_BY = "investigated_by"
    RESULTED_IN = "resulted_in"
    RESPONDED_TO = "responded_to"

    # Infrastructure
    RESOLVES_TO = "resolves_to"
    REGISTERED_BY = "registered_by"
    HOSTED_BY = "hosted_by"
    CONNECTS_TO = "connects_to"
    PROXIES_TO = "proxies_to"
    SERVES = "serves"

    # User & Identity
    USES = "uses"
    BELONGS_TO = "belongs_to"
    AUTHENTICATED_TO = "authenticated_to"
    COMPROMISED = "compromised"
    AFFECTED = "affected"

    # Endpoint & Asset
    INSTALLED_ON = "installed_on"
    EXECUTED_ON = "executed_on"
    OBSERVED_ON = "observed_on"
    CONNECTED_FROM = "connected_from"
    PURCHASED_FROM = "purchased_from"

    # Malware & Techniques
    EMPLOYS = "employs"
    DETECTS = "detects"
    MITIGATES = "mitigates"
    EXPLOITS = "exploits"
    DROPS = "drops"
    DOWNLOADS = "downloads"
    ENCODES_TO = "encodes_to"

    # Cloud & Containers
    RUNS_ON = "runs_on"
    DEPLOYED_TO = "deployed_to"
    COMMUNICATES_WITH = "communicates_with"
    EXPOSES = "exposes"
    CONTAINS = "contains"
    CONNECTED_BY = "connected_by"

    # Organizational
    PART_OF = "part_of"
    REPORTS_TO = "reports_to"
    CONTRACTS = "contracts"
    SUPPLIER_OF = "supplier_of"

    # Intelligence
    CORRELATED_WITH = "correlated_with"
    MATCHES = "matches"
    CONFIRMED_BY = "confirmed_by"
    INDICATES = "indicates"
    SHARES_PATTERN = "shares_pattern"
    SHARES_ATTRIBUTE = "shares_attribute"
    SHARES_INFRASTRUCTURE = "shares_infrastructure"

    # Hunting
    FOUND_BY = "found_by"
    RECOMMENDS = "recommends"
    RESULTS_FROM = "results_from"

    # Temporal
    PRECEDES = "precedes"
    FOLLOWS = "follows"
    EVOLVED_INTO = "evolved_into"

    # Prediction
    PREDICTS = "predicts"
    FORECASTS = "forecasts"
    RISK_OF = "risk_of"


@dataclass
class KnowledgeNode:
    """A node in the SOC Cyber Knowledge Graph.

    Wraps an entity with SOC-specific metadata for the knowledge graph.
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    entity_type: SOCKnowledgeType = SOCKnowledgeType.DOMAIN
    name: str = ""
    label: str = ""
    description: str = ""
    properties: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)

    # Temporal tracking
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    times_observed: int = 1

    # Confidence & Risk
    confidence: float = 1.0
    risk_score: float = 0.0
    severity: str = "medium"

    # Source & Ownership
    source: str = ""
    owner: str = ""
    source_connector: str = ""

    # MITRE
    mitre_technique_id: str = ""
    mitre_tactic: str = ""
    mitre_software_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "entity_type": self.entity_type.value,
            "name": self.name,
            "label": self.label or self.name,
            "description": self.description,
            "properties": self.properties,
            "tags": self.tags,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "times_observed": self.times_observed,
            "confidence": round(self.confidence, 3),
            "risk_score": round(self.risk_score, 2),
            "severity": self.severity,
            "source": self.source,
            "owner": self.owner,
        }


@dataclass
class KnowledgeRelationship:
    """An edge in the SOC Cyber Knowledge Graph.

    Connects two KnowledgeNode instances with a typed relationship.
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source_id: str = ""
    target_id: str = ""
    relation_type: SOCKnowledgeRelation = SOCKnowledgeRelation.CORRELATED_WITH
    weight: float = 1.0

    first_observed: Optional[str] = None
    last_observed: Optional[str] = None
    times_observed: int = 1

    properties: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    is_directed: bool = True
    automatic: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "relation_type": self.relation_type.value,
            "weight": round(self.weight, 3),
            "first_observed": self.first_observed,
            "last_observed": self.last_observed,
            "times_observed": self.times_observed,
            "properties": self.properties,
            "confidence": round(self.confidence, 3),
            "is_directed": self.is_directed,
            "automatic": self.automatic,
        }


@dataclass
class KnowledgeSubgraph:
    """A subset of the Cyber Knowledge Graph returned from queries."""
    nodes: List[KnowledgeNode] = field(default_factory=list)
    relationships: List[KnowledgeRelationship] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes],
            "relationships": [r.to_dict() for r in self.relationships],
            "metadata": {
                "node_count": len(self.nodes),
                "relationship_count": len(self.relationships),
                **self.metadata,
            },
        }


@dataclass
class EntityResolutionResult:
    """Result of entity resolution (deduplication)."""
    primary_id: str
    merged_ids: List[str]
    entity_type: SOCKnowledgeType
    name: str
    confidence: float
    merge_reason: str
    properties_merged: Dict[str, Any] = field(default_factory=dict)
    preserved_tags: List[str] = field(default_factory=list)


@dataclass
class RelationshipDiscoveryResult:
    """Result of automated relationship discovery."""
    source_id: str
    target_id: str
    relation_type: SOCKnowledgeRelation
    weight: float
    confidence: float
    discovery_method: str
    evidence: List[str] = field(default_factory=list)
    properties: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatHuntRecommendation:
    """A recommended threat hunt generated by the system."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    rationale: str = ""
    priority: str = "medium"  # critical, high, medium, low
    confidence: float = 0.5

    # Hunt details
    hunt_type: str = "ioc"  # ioc, infrastructure, campaign, actor, relationship, anomaly
    target_type: str = ""
    target_values: List[str] = field(default_factory=list)
    connectors: List[str] = field(default_factory=list)

    # MITRE context
    mitre_techniques: List[str] = field(default_factory=list)
    mitre_tactics: List[str] = field(default_factory=list)

    # Source
    source: str = ""  # campaign, memory, intelligence, prediction
    source_id: str = ""
    related_campaign_id: str = ""

    # Expected findings
    expected_findings: List[str] = field(default_factory=list)
    estimated_success_probability: float = 0.5

    # Automation
    automated: bool = False
    scheduled_interval_minutes: Optional[int] = None

    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "rationale": self.rationale,
            "priority": self.priority,
            "confidence": round(self.confidence, 3),
            "hunt_type": self.hunt_type,
            "target_type": self.target_type,
            "target_values": self.target_values,
            "connectors": self.connectors,
            "mitre_techniques": self.mitre_techniques,
            "mitre_tactics": self.mitre_tactics,
            "source": self.source,
            "source_id": self.source_id,
            "related_campaign_id": self.related_campaign_id,
            "expected_findings": self.expected_findings,
            "estimated_success_probability": round(self.estimated_success_probability, 3),
            "automated": self.automated,
            "scheduled_interval_minutes": self.scheduled_interval_minutes,
            "created_at": self.created_at,
        }


@dataclass
class ThreatPrediction:
    """A prediction about future threat activity."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    prediction_type: str = ""  # attack, risk, asset_exposure, identity, ioc, campaign_forecast
    title: str = ""
    description: str = ""
    likelihood: float = 0.5
    confidence: float = 0.5
    time_horizon_hours: int = 48

    # Target
    target_type: str = ""
    target_name: str = ""
    target_id: str = ""

    # Details
    predicted_value: str = ""
    actual_value: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    mitre_technique_id: str = ""
    mitre_tactic: str = ""

    # Timing
    predicted_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    validated_at: Optional[str] = None
    was_correct: Optional[bool] = None

    # Metadata
    model: str = ""
    model_version: str = "1.0"
    features: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "prediction_type": self.prediction_type,
            "title": self.title,
            "description": self.description,
            "likelihood": round(self.likelihood, 3),
            "confidence": round(self.confidence, 3),
            "time_horizon_hours": self.time_horizon_hours,
            "target_type": self.target_type,
            "target_name": self.target_name,
            "target_id": self.target_id,
            "predicted_value": self.predicted_value,
            "evidence": self.evidence,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_tactic": self.mitre_tactic,
            "predicted_at": self.predicted_at,
            "validated_at": self.validated_at,
            "was_correct": self.was_correct,
            "model": self.model,
        }


@dataclass
class HuntResult:
    """Result of an autonomous threat hunt."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    hunt_id: str = ""
    recommendation_id: str = ""
    status: str = "completed"  # running, completed, failed, cancelled
    findings: List[Dict[str, Any]] = field(default_factory=list)
    new_iocs: List[Dict[str, Any]] = field(default_factory=list)
    new_entities: List[KnowledgeNode] = field(default_factory=list)
    new_relationships: List[KnowledgeRelationship] = field(default_factory=list)
    updated_campaigns: List[str] = field(default_factory=list)
    iocs_found: int = 0
    evidence_found: int = 0
    execution_time_ms: float = 0.0
    error: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "hunt_id": self.hunt_id,
            "recommendation_id": self.recommendation_id,
            "status": self.status,
            "findings": self.findings,
            "new_iocs": self.new_iocs,
            "new_entities": [e.to_dict() for e in self.new_entities],
            "new_relationships": [r.to_dict() for r in self.new_relationships],
            "updated_campaigns": self.updated_campaigns,
            "iocs_found": self.iocs_found,
            "evidence_found": self.evidence_found,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "error": self.error,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }
