from pydantic import BaseModel, EmailStr, Field, field_validator
from datetime import datetime

class URLRequest(BaseModel):
    url: str


class RegisterRequest(BaseModel):
    full_name: str | None = Field(default=None, max_length=255)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if not any(char.isupper() for char in value):
            raise ValueError("Password must contain an uppercase letter")
        if not any(char.islower() for char in value):
            raise ValueError("Password must contain a lowercase letter")
        if not any(char.isdigit() for char in value):
            raise ValueError("Password must contain a number")
        if not any(not char.isalnum() for char in value):
            raise ValueError("Password must contain a special character")
        return value


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class ProfileUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, max_length=255)
    email: EmailStr | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        if not any(char.isupper() for char in value):
            raise ValueError("Password must contain an uppercase letter")
        if not any(char.islower() for char in value):
            raise ValueError("Password must contain a lowercase letter")
        if not any(char.isdigit() for char in value):
            raise ValueError("Password must contain a number")
        if not any(not char.isalnum() for char in value):
            raise ValueError("Password must contain a special character")
        return value


class CurrentUserResponse(BaseModel):
    id: str
    full_name: str | None
    email: str
    role: str
    roles: list[str]
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: CurrentUserResponse


class FeatureExplanation(BaseModel):
    feature: str
    impact: float


class PredictionResponse(BaseModel):
    url: str
    prediction: str
    confidence: float
    phishing_probability: float
    legitimate_probability: float
    top_features: list[FeatureExplanation]



class RiskScore(BaseModel):
    score: float
    band: str
    band_label: str
    band_color: str
    reasons: list[str]


class ModelPrediction(BaseModel):
    model_name: str
    model_version: str
    verdict: str
    confidence: float
    class_probabilities: dict[str, float] | None = None
    inference_time_ms: float | None = None
    available: bool = True
    explanation: str | None = None


class SHAPFeature(BaseModel):
    feature_name: str
    shap_value: float
    abs_shap_value: float
    rank: int
    feature_value: object | None = None
    importance_percent: float | None = None
    explanation: str | None = None


class RiskBreakdownItem(BaseModel):
    reason: str
    score: float
    description: str


class ExplanationAvailability(BaseModel):
    available: bool
    reason: str | None = None

class WebsiteInformationResponse(BaseModel):
    original_url: str
    protocol: str | None = None
    domain: str | None = None
    root_domain: str | None = None
    subdomain: str | None = None
    tld: str | None = None
    port: int | None = None
    path: str | None = None
    query_string: str | None = None
    fragment: str | None = None
    https_enabled: bool = False


class IPInformationResponse(BaseModel):
    ipv4: list[str] = []
    ipv6: list[str] = []
    reverse_dns: str | None = None
    hostname: str | None = None


class GeographicLocationResponse(BaseModel):
    country: str | None = None
    country_code: str | None = None
    region: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    timezone: str | None = None
    isp: str | None = None
    organization: str | None = None
    asn: str | None = None


class WhoisResponse(BaseModel):
    registrar: str | None = None
    domain_age_days: int | None = None
    creation_date: datetime | None = None
    updated_date: datetime | None = None
    expiration_date: datetime | None = None
    registrant_country: str | None = None


class SSLCertificateResponse(BaseModel):
    certificate_issuer: str | None = None
    subject: str | None = None
    issuer_country: str | None = None
    issuer_organization: str | None = None
    issuer_common_name: str | None = None
    subject_country: str | None = None
    subject_organization: str | None = None
    subject_common_name: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    days_remaining: int | None = None
    certificate_valid: bool = False
    tls_version: str | None = None
    validation_error: str | None = None


class DNSRecordsResponse(BaseModel):
    a: list[str] = []
    aaaa: list[str] = []
    mx: list[str] = []
    ns: list[str] = []
    txt: list[str] = []
    cname: list[str] = []


class HTTPResponseAnalysis(BaseModel):
    status_code: int | None = None
    final_url: str | None = None
    redirect_count: int = 0
    response_time_ms: float | None = None
    content_type: str | None = None
    server: str | None = None
    x_powered_by: str | None = None
    page_title: str | None = None


class URLStatisticsResponse(BaseModel):
    url_length: int = 0
    hostname_length: int = 0
    path_length: int = 0
    query_length: int = 0
    dot_count: int = 0
    hyphen_count: int = 0
    digit_count: int = 0
    special_character_count: int = 0
    entropy: float = 0.0
    subdomain_count: int = 0


class SecurityIssueResponse(BaseModel):
    code: str
    title: str
    explanation: str
    severity: str
    recommendation: str


class SecurityHeaderResponse(BaseModel):
    header: str
    present: bool
    value: str | None = None
    severity: str
    description: str
    recommendation: str


class SecurityAnalysisResponse(BaseModel):
    security_score: int = Field(..., ge=0, le=100)
    risk_level: str
    grade: str
    security_headers: list[SecurityHeaderResponse] = []
    issues: list[SecurityIssueResponse] = []
    explanations: list[str] = []


class ThreatIntelSummaryResponse(BaseModel):
    overall_verdict: str | None = None
    threat_count: int = 0
    virustotal_malicious: int | None = None
    virustotal_suspicious: int | None = None
    virustotal_harmless: int | None = None
    virustotal_reputation: int | None = None
    gsb_unsafe: bool | None = None
    gsb_threat_type: str | None = None
    abuseipdb_confidence: float | None = None
    abuseipdb_country: str | None = None
    abuseipdb_is_tor: bool | None = None
    phishtank_match: bool | None = None
    openphish_match: bool | None = None
    sources_queried: int = 0


class AnalysisResponse(BaseModel):
    analysis_id: str
    url: str
    status: str
    final_verdict: str
    confidence_score: float
    risk_score: RiskScore
    website_information: WebsiteInformationResponse | None = None
    ip_information: IPInformationResponse | None = None
    geographic_location: GeographicLocationResponse | None = None
    whois: WhoisResponse | None = None
    ssl_certificate: SSLCertificateResponse | None = None
    dns_records: DNSRecordsResponse | None = None
    threat_intel: ThreatIntelSummaryResponse | None = None
    http_response: HTTPResponseAnalysis | None = None
    security_analysis: SecurityAnalysisResponse | None = None
    url_statistics: URLStatisticsResponse | None = None
    model_predictions: list[ModelPrediction]
    top_shap_features: list[SHAPFeature]
    risk_breakdown: list[RiskBreakdownItem] = []
    executive_summary: str | None = None
    global_feature_importance: list[dict] = []
    shap: ExplanationAvailability = ExplanationAvailability(available=False, reason="SHAP explanation unavailable.")
    processing_time_ms: float
    submitted_at: datetime


class DashboardScanResponse(BaseModel):
    analysis_id: str
    url: str
    final_verdict: str
    risk_score: float
    submitted_at: datetime


class DashboardStatsResponse(BaseModel):
    total_scans: int
    scans_today: int
    phishing_detected: int
    legitimate_detected: int
    detection_rate: float
    avg_risk_score: float
    recent_scans: list[DashboardScanResponse]


