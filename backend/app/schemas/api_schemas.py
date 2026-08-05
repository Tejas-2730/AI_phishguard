"""
PhishGuard – Complete API Schemas
====================================
All Pydantic v2 request/response models for every endpoint group.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, EmailStr, Field, field_validator


# ── Auth ─────────────────────────────────────────────────────────────────────

class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=100)
    full_name: Optional[str] = Field(None, max_length=255)

    @field_validator("password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one digit")
        return v


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class MFARequiredResponse(BaseModel):
    """Returned when the account has MFA enabled and a code is required."""

    mfa_required: bool = True
    mfa_challenge_token: str
    expires_in: int = 300


class LoginResponse(BaseModel):
    """Union-shaped login response: either tokens or an MFA challenge."""

    access_token: str | None = None
    refresh_token: str | None = None
    token_type: str = "bearer"
    expires_in: int = 0
    mfa_required: bool = False
    mfa_challenge_token: str | None = None


class MFASetupResponse(BaseModel):
    secret: str
    otpauth_uri: str
    qr_code_data_uri: str


class MFAConfirmRequest(BaseModel):
    totp_code: str


class MFAVerifyRequest(BaseModel):
    mfa_challenge_token: str
    totp_code: str | None = None
    recovery_code: str | None = None


class MFADisableRequest(BaseModel):
    current_password: str
    totp_code: str | None = None
    recovery_code: str | None = None


class MFAStatusResponse(BaseModel):
    enabled: bool
    last_verified_at: datetime | None = None
    recovery_codes_remaining: int = 0


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str = Field(..., min_length=8, max_length=100)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=100)
    confirm_password: str = Field(..., min_length=8, max_length=100)

    @field_validator("new_password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one digit")
        return v


class UserResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: Optional[str]
    is_active: bool
    is_verified: bool
    roles: list[str]
    created_at: datetime
    last_login_at: Optional[datetime]
    model_config = {"from_attributes": True}


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(None, max_length=255)


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(None, max_length=255)
    email: Optional[EmailStr] = None


# ── Analysis ──────────────────────────────────────────────────────────────────

class AnalyzeURLRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
    include_threat_intel: bool = True
    include_content: bool = False

    @field_validator("url")
    @classmethod
    def normalize_url_scheme(cls, v: str) -> str:
        val = v.strip()
        if not val.lower().startswith(("http://", "https://")):
            val = "https://" + val
        return val


class FeatureVectorResponse(BaseModel):
    # URL
    url_length: Optional[float] = None
    hostname_length: Optional[float] = None
    path_length: Optional[float] = None
    has_https: Optional[int] = None
    subdomain_count: Optional[float] = None
    url_entropy: Optional[float] = None
    digit_ratio: Optional[float] = None
    dot_count: Optional[float] = None
    hyphen_count: Optional[float] = None
    at_symbol_count: Optional[float] = None
    has_ip_address: Optional[int] = None
    # WHOIS
    domain_age_days: Optional[float] = None
    domain_lifetime_days: Optional[float] = None
    has_whois: Optional[int] = None
    is_recently_registered: Optional[int] = None
    name_server_count: Optional[float] = None
    # SSL
    ssl_is_valid: Optional[int] = None
    ssl_cert_age_days: Optional[float] = None
    ssl_days_until_expiry: Optional[float] = None
    ssl_is_self_signed: Optional[int] = None
    ssl_is_wildcard: Optional[int] = None
    # HTML
    form_count: Optional[float] = None
    has_login_form: Optional[int] = None
    password_field_count: Optional[float] = None
    hidden_iframe_count: Optional[float] = None
    external_link_count: Optional[float] = None
    script_count: Optional[float] = None
    has_suspicious_keywords: Optional[int] = None
    # Threat Intel
    vt_malicious_count: Optional[float] = None
    gsb_is_unsafe: Optional[int] = None
    abuseipdb_confidence_score: Optional[float] = None

    # Extra Phase 4 features
    special_char_count: Optional[float] = None
    login_keyword_count: Optional[float] = None
    phishing_keyword_count: Optional[float] = None
    brand_keyword_count: Optional[float] = None

    model_config = {"extra": "allow"}


class ModelPredictionResponse(BaseModel):
    model_name: str
    model_version: str
    verdict: str
    confidence: float
    class_probabilities: Optional[dict[str, float]] = None
    inference_time_ms: Optional[float] = None


class SHAPFeatureItem(BaseModel):
    feature_name: str
    shap_value: float
    abs_shap_value: float
    feature_value: Optional[float] = None
    rank: int


class RiskScoreResponse(BaseModel):
    score: int = Field(..., ge=0, le=100)
    band: str
    band_label: str
    band_color: str
    level: Optional[str] = None   # LOW | MEDIUM | HIGH | CRITICAL
    ml_contribution: Optional[int] = None
    ti_contribution: Optional[int] = None
    heuristic_contribution: Optional[int] = None
    reasons: list[str] = []


class ThreatIntelSummaryResponse(BaseModel):
    overall_verdict: Optional[str] = None
    threat_count: int = 0
    virustotal_malicious: Optional[int] = None
    virustotal_suspicious: Optional[int] = None
    virustotal_harmless: Optional[int] = None
    virustotal_reputation: Optional[int] = None
    gsb_unsafe: Optional[bool] = None
    gsb_threat_type: Optional[str] = None
    abuseipdb_confidence: Optional[float] = None
    abuseipdb_country: Optional[str] = None
    abuseipdb_is_tor: Optional[bool] = None
    phishtank_match: Optional[bool] = None
    openphish_match: Optional[bool] = None
    urlhaus_match: Optional[bool] = None
    sources_queried: int = 4


class SHAPFeatureNewItem(BaseModel):
    feature: str
    value: Optional[Any] = None
    impact: float
    direction: str

def map_shap_features(top_features: list[Any]) -> list[SHAPFeatureNewItem]:
    feature_map = {
        "domain_age_days": "domain_age",
        "ssl_is_valid": "ssl_valid",
        "url_length": "url_length",
        "has_https": "has_https",
        "subdomain_count": "subdomain_count",
        "dot_count": "dot_count",
        "form_count": "form_count",
        "has_login_form": "has_login_form",
        "password_field_count": "password_field_count",
        "vt_malicious_count": "vt_malicious_count",
        "gsb_is_unsafe": "gsb_is_unsafe",
        "abuseipdb_confidence_score": "abuseipdb_confidence_score",
    }
    
    boolean_features = {
        "ssl_is_valid", "has_https", "has_port", "has_ip_address", 
        "is_recently_registered", "ssl_is_self_signed", "ssl_is_wildcard", 
        "has_whois", "has_login_form", "has_meta_refresh", "has_suspicious_redirect", 
        "has_suspicious_keywords", "gsb_is_unsafe", "abuseipdb_is_tor"
    }

    res_list = []
    for f in top_features:
        if isinstance(f, dict):
            feat_name = f.get("feature_name", "")
            shap_val = f.get("shap_value", 0.0)
            feat_val = f.get("feature_value")
        else:
            feat_name = getattr(f, "feature_name", "")
            shap_val = getattr(f, "shap_value", 0.0)
            feat_val = getattr(f, "feature_value", None)
            
        mapped_name = feature_map.get(feat_name, feat_name)
        direction = "safe" if shap_val < 0 else "risk"
        impact = -shap_val

        if feat_name in boolean_features:
            if feat_val is not None:
                feat_val = bool(feat_val)

        res_list.append(SHAPFeatureNewItem(
            feature=mapped_name,
            value=feat_val,
            impact=round(impact, 4),
            direction=direction
        ))
    return res_list


class EvidenceItemResponse(BaseModel):
    """A single piece of evidence supporting or detracting from trust."""
    description: str
    severity: str  # positive | negative | neutral | unavailable
    source: str
    category: str
    confidence: float
    timestamp: str
    recommendation: Optional[str] = None
    detail: Optional[dict[str, Any]] = None


class TrustCategoryResultResponse(BaseModel):
    """Result for one trust category with score, confidence, evidence."""
    category: str
    score: int
    confidence: str  # high | medium | low | unavailable
    reasoning: str
    weight: float
    contribution: float
    evidence_count: int
    evidence: list[EvidenceItemResponse] = []


class TrustEvaluationResponse(BaseModel):
    """Complete multi-layer trust evaluation result."""
    overall_trust_score: int
    overall_risk_score: int
    evidence_confidence: str
    privacy_grade: str
    security_grade: str
    shopping_recommendation: str
    executive_summary: str
    categories: list[TrustCategoryResultResponse] = []
    evidence: list[EvidenceItemResponse] = []
    total_evidence_items: int = 0


class AnalysisResponse(BaseModel):

    technology_detection: dict[str, list[str]] | None = None
    analysis_id: uuid.UUID
    url: str
    status: str
    final_verdict: Optional[str] = None
    confidence_score: Optional[float] = None
    risk_score: Optional[RiskScoreResponse] = None
    threat_intel: Optional[ThreatIntelSummaryResponse] = None
    model_predictions: list[ModelPredictionResponse] = []
    top_shap_features: list[SHAPFeatureItem] = []
    shap_features: list[SHAPFeatureNewItem] = []
    features: Optional[FeatureVectorResponse] = None
    processing_time_ms: Optional[int] = None
    is_cached: bool = False
    submitted_at: datetime
    completed_at: Optional[datetime] = None
    ensemble_method: Optional[str] = None
    lime_explanation: Optional[list[str]] = None

    # Website Intelligence Fields
    website_information: Optional[Any] = None
    ip_information: Optional[Any] = None
    geographic_location: Optional[Any] = None
    whois: Optional[Any] = None
    ssl_certificate: Optional[Any] = None
    dns_records: Optional[Any] = None
    http_response: Optional[Any] = None
    security_analysis: Optional[Any] = None
    url_statistics: Optional[Any] = None

    # New Website Trust Intelligence Fields
    overall_trust: Optional[int] = None
    overallTrust: Optional[int] = None
    security_score: Optional[int] = None
    securityScore: Optional[int] = None
    shopping_score: Optional[int] = None
    shoppingScore: Optional[int] = None
    privacy_score: Optional[int] = None
    privacyScore: Optional[int] = None
    business_score: Optional[int] = None
    businessScore: Optional[int] = None
    community_score: Optional[int] = None
    communityScore: Optional[int] = None
    review_summary: Optional[Any] = None
    reviewSummary: Optional[Any] = None
    recommendations: Optional[list[str]] = None
    warnings: Optional[list[str]] = None
    trust_breakdown: Optional[dict[str, Any]] = None
    trustBreakdown: Optional[dict[str, Any]] = None

    # Modular Trust Extensions
    category: Optional[str] = None
    privacy_grade: Optional[str] = None
    privacyGrade: Optional[str] = None
    brand_impersonation: Optional[Any] = None
    brandImpersonation: Optional[Any] = None
    buying_recommendation: Optional[str] = None
    buyingRecommendation: Optional[str] = None
    transparency_score: Optional[int] = None
    transparencyScore: Optional[int] = None
    risk_breakdown: Optional[list[str]] = None
    riskBreakdown: Optional[list[str]] = None
    technology_stack: Optional[Any] = None
    technologyStack: Optional[Any] = None
    popularity: Optional[Any] = None
    business_profile: Optional[Any] = None
    businessProfile: Optional[Any] = None

    # AI Website Intelligence Modules
    understanding: Optional[Any] = None
    buying_advisor: Optional[Any] = None
    fake_store: Optional[Any] = None
    scam_patterns: Optional[Any] = None
    content_analysis: Optional[Any] = None
    contact_verification: Optional[Any] = None
    product_analysis: Optional[Any] = None
    confidence_engine: Optional[Any] = None
    trust_timeline: Optional[Any] = None

    # 🌟 NEW: Phase 1 - Evidence Engine & Multi-Layer Trust Fields
    trust_evaluation: Optional[TrustEvaluationResponse] = None
    evidence: Optional[list[EvidenceItemResponse]] = None
    evidence_confidence: Optional[str] = None
    security_grade: Optional[str] = None
    executive_summary: Optional[str] = None
    overall_risk_score: Optional[int] = None
    popularity_score: Optional[int] = None
    threat_intel_score: Optional[int] = None
    ai_prediction_score: Optional[int] = None

    # 🌟 NEW: Phase 3 - Reputation Engine Fields
    trust_score: Optional[int] = None
    risk_score_value: Optional[int] = None
    confidence_score_value: Optional[int] = None
    trust_caps: Optional[list[dict[str, Any]]] = None
    trust_floors: Optional[list[dict[str, Any]]] = None
    positive_factors: Optional[list[str]] = None
    negative_factors: Optional[list[str]] = None
    score_breakdown: Optional[list[str]] = None
    trust_summary: Optional[str] = None
    shopping_decision: Optional[dict[str, Any]] = None
    enhanced_shopping_recommendation: Optional[str] = None
    known_trusted_domain: Optional[bool] = None
    known_brand: Optional[str] = None
    trust_level: Optional[str] = None
    trust_cap_signals: Optional[dict[str, Any]] = None

    model_config = {"from_attributes": True}


class AnalyzeFlatRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


class AnalyzeFlatResponse(BaseModel):
    url: str
    prediction: str
    confidence: float
    risk_score: int
    features: dict[str, Any]
    model_version: str


# ── Predictions / History ─────────────────────────────────────────────────────

class AnalysisSummaryResponse(BaseModel):
    analysis_id: uuid.UUID
    url: str
    final_verdict: Optional[str] = None
    confidence_score: Optional[float] = None
    risk_score: Optional[int] = None
    risk_band: Optional[str] = None
    submitted_at: datetime
    processing_time_ms: Optional[int] = None
    model_config = {"from_attributes": True}


class PaginatedResponse(BaseModel):
    items: list[Any]
    total: int
    page: int
    page_size: int
    total_pages: int


class HistoryFilterParams(BaseModel):
    verdict: Optional[str] = None
    min_risk_score: Optional[int] = None
    max_risk_score: Optional[int] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None


# ── Dashboard ──────────────────────────────────────────────────────────────────

class DashboardStatsResponse(BaseModel):
    total_scans: int
    phishing_detected: int
    legitimate_detected: int
    avg_risk_score: float
    avg_processing_time_ms: float
    scans_today: int
    scans_this_week: int
    detection_rate: float
    top_phishing_features: list[dict[str, Any]] = []
    recent_scans: list[AnalysisSummaryResponse] = []


class ScanTrendPoint(BaseModel):
    date: str
    total: int
    phishing: int
    legitimate: int


class DashboardTrendsResponse(BaseModel):
    daily_trends: list[ScanTrendPoint] = []
    verdict_distribution: dict[str, int] = {}
    risk_band_distribution: dict[str, int] = {}
    top_tlds: list[dict[str, Any]] = []
    top_domains: list[dict[str, Any]] = []
    top_countries: list[dict[str, Any]] = []
    threat_types: list[dict[str, Any]] = []


# ── SHAP ─────────────────────────────────────────────────────────────────────

class SHAPAnalysisResponse(BaseModel):
    analysis_id: uuid.UUID
    model_name: str
    explanation_type: str
    base_value: Optional[float] = None
    top_features: list[SHAPFeatureItem] = []
    shap_features: list[SHAPFeatureNewItem] = []
    plot_url: Optional[str] = None
    created_at: Optional[datetime] = None


class GlobalSHAPResponse(BaseModel):
    model_name: str
    top_features: list[SHAPFeatureItem] = []
    total_features: int = 0
    plot_url: Optional[str] = None


# ── Threat Intelligence ────────────────────────────────────────────────────────

class ThreatIntelDetailResponse(BaseModel):
    analysis_id: uuid.UUID
    url: str
    overall_verdict: Optional[str] = None
    sources_queried: int = 0
    virustotal: Optional[dict[str, Any]] = None
    safe_browsing: Optional[dict[str, Any]] = None
    abuseipdb: Optional[dict[str, Any]] = None
    whois: Optional[dict[str, Any]] = None
    ssl: Optional[dict[str, Any]] = None
    created_at: Optional[datetime] = None


# ── Reports ───────────────────────────────────────────────────────────────────

class ReportRequest(BaseModel):
    report_type: str = Field(..., description="analysis_report | batch_report | research_export")
    analysis_ids: Optional[list[uuid.UUID]] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    format: str = Field("pdf", description="pdf | csv | json")


class ReportResponse(BaseModel):
    report_id: uuid.UUID
    report_type: str
    status: str
    file_path: Optional[str] = None
    download_url: Optional[str] = None
    created_at: datetime
    model_config = {"from_attributes": True}


# ── Admin ─────────────────────────────────────────────────────────────────────

class AdminUserListResponse(BaseModel):
    users: list[UserResponse]
    total: int


class AdminUserUpdateRequest(BaseModel):
    is_active: Optional[bool] = None
    is_verified: Optional[bool] = None
    role: Optional[str] = None


class ModelVersionResponse(BaseModel):
    model_name: str
    version: str
    is_active: bool
    accuracy: Optional[float] = None
    roc_auc: Optional[float] = None
    trained_at: Optional[datetime] = None
    file_path: Optional[str] = None
    model_config = {"from_attributes": True}


class SystemHealthResponse(BaseModel):
    status: str
    database: str
    redis: str
    models_loaded: list[str]
    version: str
    uptime_seconds: float


# ── Error ─────────────────────────────────────────────────────────────────────

class ErrorResponse(BaseModel):
    detail: str
    error_code: Optional[str] = None


# ── AI Question Answering (Module 17) ──────────────────────────────────────────

class AskQuestionRequest(BaseModel):
    question: str


class AskQuestionResponse(BaseModel):
    answer: str


# ═══════════════════════════════════════════════════════════════════════════
# Phase 6 – Website Intelligence Report & Module-Specific Schemas
# ═══════════════════════════════════════════════════════════════════════════

class HostingIntelligenceResponse(BaseModel):
    """Hosting provider and infrastructure intelligence."""
    hosting_provider: Optional[str] = None
    cloud_provider: Optional[str] = None
    hosting_type: Optional[str] = None
    is_shared_hosting: bool = False
    asn: Optional[str] = None
    asn_organization: Optional[str] = None
    country: Optional[str] = None
    hostname: Optional[str] = None
    reverse_ip_lookup: Optional[str] = None
    hosting_score: int = 50
    hosting_confidence: Optional[str] = None
    reasons: list[str] = []


class DomainIntelligenceResponse(BaseModel):
    """Domain registration intelligence with risk indicators."""
    registrar: Optional[str] = None
    registrar_reputation: Optional[str] = None
    registrar_score: int = 60
    is_high_risk_registrar: bool = False
    dnssec_enabled: bool = False
    dnssec_status: Optional[str] = None
    name_servers: list[str] = []
    creation_date: Optional[str] = None
    expiry_date: Optional[str] = None
    domain_age_days: int = 0
    domain_age_years: int = 0
    days_until_expiry: Optional[int] = None
    is_expiring_soon: bool = False
    renewal_frequency: Optional[str] = None
    domain_timeline: list[dict[str, Any]] = []
    risk_indicators: list[dict[str, Any]] = []
    domain_trust_score: int = 50
    domain_confidence: Optional[str] = None


class BusinessIdentityResponse(BaseModel):
    """Enhanced business identity and verification data."""
    model_config = {"extra": "allow"}
    company_name: Optional[str] = None
    brand_name: Optional[str] = None
    business_description: Optional[str] = None
    industry: Optional[str] = None
    industry_confidence: Optional[float] = None
    company_size: Optional[str] = None
    estimated_employees: Optional[int] = None
    years_in_business: Optional[int] = None
    social_media: dict[str, Any] = {}
    business_confidence_score: int = 50
    verification_status: Optional[str] = None
    transparency_score: int = 50
    owner_hidden: bool = True


class TechnologyIntelligenceResponse(BaseModel):
    """Detected technology stack with risk scoring."""
    frameworks: list[str] = []
    platforms: list[str] = []
    servers: list[str] = []
    cdn: list[str] = []
    analytics: list[str] = []
    languages: list[str] = []
    payment_processors: list[str] = []
    security_technology: list[str] = []
    ecommerce_platforms: list[str] = []
    technology_risk_score: int = 50
    technology_confidence: Optional[str] = None


class ReviewIntelligenceResponse(BaseModel):
    """Aggregated review intelligence from multiple providers."""
    average_rating: Optional[float] = None
    total_reviews: int = 0
    total_sources: int = 0
    overall_review_score: int = 50
    review_confidence: Optional[str] = None
    fake_review_probability: Optional[float] = None
    reddit_sentiment: Optional[float] = None
    reddit_mentions: int = 0
    top_complaints: list[str] = []
    top_positive_feedback: list[str] = []
    ai_review_summary: Optional[str] = None
    provider_reviews: dict[str, Any] = {}


class PrivacyIntelligenceResponse(BaseModel):
    """Privacy audit results with grade and tracking details."""
    privacy_policy_exists: bool = False
    cookie_policy_exists: bool = False
    trackers_count: int = 0
    ads_count: int = 0
    third_party_requests: int = 0
    fingerprinting_detected: bool = False
    session_replay_detected: bool = False
    cross_site_requests: int = 0
    privacy_score: int = 50
    privacy_grade: Optional[str] = None
    evidence: list[EvidenceItemResponse] = []


class ScamPatternResponse(BaseModel):
    """Detected scam patterns and indicators."""
    scam_probability: float = 0.0
    fake_countdown_timers: bool = False
    fake_discounts: bool = False
    fake_support: bool = False
    subscription_trap: bool = False
    crypto_scam: bool = False
    investment_scam: bool = False
    romance_scam: bool = False
    dropshipping_patterns: bool = False
    impossible_prices: bool = False
    detected_patterns: list[str] = []
    evidence: list[EvidenceItemResponse] = []


class FakeStoreResponse(BaseModel):
    """Fake store detection results."""
    is_fake_store: bool = False
    fake_store_probability: float = 0.0
    indicators: list[str] = []
    has_massive_discounts: bool = False
    missing_contact: bool = False
    missing_legal_pages: bool = False
    evidence: list[EvidenceItemResponse] = []


class RecommendationResponse(BaseModel):
    """AI recommendations for interacting with the website."""
    overall_verdict: str = "unknown"
    safe_to_browse: bool = False
    safe_to_buy: bool = False
    safe_to_download: bool = False
    safe_to_login: bool = False
    safe_to_enter_card: bool = False
    safe_for_children: bool = False
    safe_for_business: bool = False
    buying_recommendation: Optional[str] = None
    recommendation_confidence: Optional[str] = None


class ExplanationResponse(BaseModel):
    """Human-readable explanation of trust scores."""
    positive_signals: list[dict[str, Any]] = []
    negative_signals: list[dict[str, Any]] = []
    trust_breakdown_explanation: Optional[str] = None
    risk_factors: list[str] = []
    positive_factors: list[str] = []
    confidence_explanation: Optional[str] = None
    human_readable_summary: Optional[str] = None


class EvidenceTimelineResponse(BaseModel):
    """Chronological evidence timeline."""
    evidence: list[EvidenceItemResponse] = []
    total_items: int = 0
    positive_count: int = 0
    negative_count: int = 0
    neutral_count: int = 0


class PopularityIntelligenceResponse(BaseModel):
    """Popularity and web presence metrics — evidence-driven."""
    popularity_score: int = 0
    popularity_confidence: Optional[float] = None
    popularity_confidence_label: Optional[str] = None
    popularity_level: Optional[str] = None
    popularity_level_label: Optional[str] = None
    brand_recognition: Optional[float] = None
    traffic_confidence: Optional[str] = None
    market_presence: Optional[str] = None
    estimated_traffic: Optional[str] = None
    social_media_presence: dict[str, Any] = {}
    # Evidence-driven fields
    evidence_summary: Optional[str] = None
    evidence_confidence: Optional[int] = None
    sources_available: Optional[int] = None
    sources_total: Optional[int] = None
    evidence: Optional[dict[str, Any]] = None
    evidence_scores: Optional[dict[str, Any]] = None
    reasoning: Optional[list[str]] = None
    weights_used: Optional[dict[str, float]] = None


class TrustDetailResponse(BaseModel):
    """Comprehensive trust evaluation for a domain."""
    overall_trust: Optional[int] = None
    overall_risk_score: Optional[int] = None
    overall_trust_score: Optional[int] = None
    security_score: Optional[int] = None
    business_score: Optional[int] = None
    shopping_score: Optional[int] = None
    privacy_score: Optional[int] = None
    community_score: Optional[int] = None
    popularity_score: Optional[int] = None
    threat_intel_score: Optional[int] = None
    ai_prediction_score: Optional[int] = None
    security_grade: Optional[str] = None
    privacy_grade: Optional[str] = None
    evidence_confidence: Optional[str] = None
    executive_summary: Optional[str] = None
    trust_evaluation: Optional[TrustEvaluationResponse] = None


class WebsiteIntelligenceReport(BaseModel):
    """
    Master response object containing ALL intelligence modules.
    Returned by comprehensive analysis endpoints.
    """
    analysis_id: uuid.UUID
    url: str
    status: str
    timestamp: str = ""

    # Core analysis
    final_verdict: Optional[str] = None
    confidence_score: Optional[float] = None
    risk_score: Optional[RiskScoreResponse] = None
    threat_intel: Optional[ThreatIntelSummaryResponse] = None
    features: Optional[FeatureVectorResponse] = None
    processing_time_ms: Optional[int] = None

    # Trust scoring
    trust_score: Optional[TrustDetailResponse] = None

    # Intelligence modules
    website_profile: Optional[dict[str, Any]] = None
    business_profile: Optional[BusinessIdentityResponse] = None
    hosting: Optional[HostingIntelligenceResponse] = None
    domain: Optional[DomainIntelligenceResponse] = None
    whois: Optional[dict[str, Any]] = None
    ssl: Optional[dict[str, Any]] = None
    dns: Optional[dict[str, Any]] = None
    technology: Optional[TechnologyIntelligenceResponse] = None
    privacy: Optional[PrivacyIntelligenceResponse] = None
    shopping: Optional[dict[str, Any]] = None
    reviews: Optional[ReviewIntelligenceResponse] = None
    scam_patterns: Optional[ScamPatternResponse] = None
    fake_store: Optional[FakeStoreResponse] = None
    popularity: Optional[PopularityIntelligenceResponse] = None
    brand: Optional[dict[str, Any]] = None
    categories: Optional[dict[str, Any]] = None
    recommendations: Optional[RecommendationResponse] = None
    explanations: Optional[ExplanationResponse] = None
    evidence: Optional[EvidenceTimelineResponse] = None
    ai_summary: Optional[dict[str, Any]] = None
    qa: Optional[dict[str, Any]] = None

    # Timeline
    timeline: Optional[dict[str, Any]] = None

    # Warnings & signals
    warnings: list[str] = []
    positive_signals: list[str] = []
    negative_signals: list[str] = []

    model_config = {"from_attributes": True, "extra": "allow"}


class TimelinePoint(BaseModel):
    """A single point in the trust timeline."""
    event: str
    date: str
    detail: Optional[str] = None
    severity: Optional[str] = None


class TrustTimelineResponse(BaseModel):
    """Complete trust timeline for a domain."""
    events: list[TimelinePoint] = []
    total_events: int = 0


class ExportResponse(BaseModel):
    """Export response with download URL or content."""
    filename: str
    format: str
    content_type: str
    data: Any = None
    download_url: Optional[str] = None
    size_bytes: Optional[int] = None

