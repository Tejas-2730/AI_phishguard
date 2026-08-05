"""
PhishGuard AI – Campaign API Schemas
======================================
Phase 14: Pydantic models for campaign request/response types.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class CampaignBuildRequest(BaseModel):
    """Request to build a campaign from reports."""
    report_ids: List[str] = Field(default_factory=list)
    name: str = ""
    description: str = ""


class CampaignUpdateRequest(BaseModel):
    """Request to update a campaign."""
    name: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    learning_tags: Optional[List[str]] = None
    false_positive: Optional[bool] = None


class CampaignMergeRequest(BaseModel):
    """Request to merge multiple campaigns."""
    campaign_ids: List[str]
    name: str = ""


class CampaignResponse(BaseModel):
    """Campaign response."""
    campaign_id: str = ""
    name: str = ""
    description: str = ""
    status: str = "identified"
    incident_count: int = 0
    infrastructure_clusters: List[Dict[str, Any]] = []
    threat_actor: Optional[Dict[str, Any]] = None
    risk: Optional[Dict[str, Any]] = None
    overall_confidence: float = 0.0
    first_seen: str = ""
    last_seen: str = ""
    created_at: str = ""
    updated_at: str = ""


class CampaignListResponse(BaseModel):
    """List of campaigns."""
    campaigns: List[Dict[str, Any]] = []
    total: int = 0
    statistics: Dict[str, Any] = Field(default_factory=dict)


class CampaignGraphResponse(BaseModel):
    """Campaign graph visualization."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    node_count: int = 0
    edge_count: int = 0
    layout: str = "force_directed"
    center_node: str = ""


class CampaignTimelineResponse(BaseModel):
    """Campaign timeline events."""
    events: List[Dict[str, Any]] = []
    total_events: int = 0


class CampaignInfrastructureResponse(BaseModel):
    """Campaign infrastructure clusters."""
    clusters: List[Dict[str, Any]] = []
    total_clusters: int = 0


class CampaignVictimsResponse(BaseModel):
    """Campaign victim overlap."""
    shared_domains: List[Dict[str, Any]] = []
    shared_identities: List[Dict[str, Any]] = []
    shared_endpoints: List[Dict[str, Any]] = []
    total_reports: int = 0


class CampaignHuntResponse(BaseModel):
    """Campaign hunt suggestions."""
    hunts: List[Dict[str, Any]] = []
    total_hunts: int = 0


class CampaignSearchResponse(BaseModel):
    """Campaign search results."""
    results: List[Dict[str, Any]] = []
    total: int = 0


class CampaignReportResponse(BaseModel):
    """Campaign report response."""
    report: Dict[str, Any] = Field(default_factory=dict)
    campaign_id: str = ""
