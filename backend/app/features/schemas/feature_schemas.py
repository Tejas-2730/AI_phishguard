"""
PhishGuard – Feature Schemas (Pydantic v2)
===========================================
Data contracts for every feature group and the final composite feature vector.

Design decisions:
  - Every numeric field is Optional[float] so a single extractor failure
    (e.g. WHOIS timeout) does not discard the whole record. The ML pipeline
    imputes missing values using the training-set median.
  - bool features use Optional[int] (0/1) rather than bool because
    scikit-learn and most ML libraries expect numeric arrays. Pydantic
    validates the bool domain and stores as int.
  - field(..., ge=0) enforces non-negativity at the schema layer, catching
    bugs in extractors before they reach the model.
  - FeatureVector.to_ml_array() returns a numpy array in canonical column
    order for direct consumption by trained models.
  - All schemas are JSON-serializable (model.model_dump()) for the API
    response and for storage in the JSONB raw_features column.
"""

from __future__ import annotations

from typing import Any, Optional

import numpy as np
from pydantic import BaseModel, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Group A – URL Lexical Features (22 features)
# ---------------------------------------------------------------------------

class URLFeatureSchema(BaseModel):
    """22 offline features computed purely from the URL string."""

    # Lengths
    url_length: Optional[float] = Field(None, ge=0, description="Total URL character count")
    hostname_length: Optional[float] = Field(None, ge=0)
    path_length: Optional[float] = Field(None, ge=0)
    query_length: Optional[float] = Field(None, ge=0)
    fragment_length: Optional[float] = Field(None, ge=0)

    # Character counts
    dot_count: Optional[float] = Field(None, ge=0)
    hyphen_count: Optional[float] = Field(None, ge=0)
    underscore_count: Optional[float] = Field(None, ge=0)
    slash_count: Optional[float] = Field(None, ge=0)
    question_mark_count: Optional[float] = Field(None, ge=0)
    equal_sign_count: Optional[float] = Field(None, ge=0)
    percent_sign_count: Optional[float] = Field(None, ge=0)
    ampersand_count: Optional[float] = Field(None, ge=0)
    at_symbol_count: Optional[float] = Field(None, ge=0)

    # Structural
    has_https: Optional[int] = Field(None, ge=0, le=1)
    has_port: Optional[int] = Field(None, ge=0, le=1)
    has_ip_address: Optional[int] = Field(None, ge=0, le=1)
    subdomain_count: Optional[float] = Field(None, ge=0)
    path_depth: Optional[float] = Field(None, ge=0)
    query_param_count: Optional[float] = Field(None, ge=0)

    # Statistical
    url_entropy: Optional[float] = Field(None, ge=0, le=8)
    digit_ratio: Optional[float] = Field(None, ge=0, le=1)

    # ── Phase 2 advanced features (additive — trained models ignore these
    #    until retrained; feature_selector chooses by mutual information) ──
    domain_entropy: Optional[float] = Field(None, ge=0, le=8,
        description="Shannon entropy of the registrable domain label")
    suspicious_keyword_count: Optional[float] = Field(None, ge=0,
        description="Count of phishing-indicative keywords in the URL")
    tld_risk_score: Optional[float] = Field(None, ge=0, le=1,
        description="1.0 if the TLD is on the high-risk TLD list")
    has_unicode: Optional[int] = Field(None, ge=0, le=1,
        description="1 if hostname contains non-ASCII characters")
    has_punycode: Optional[int] = Field(None, ge=0, le=1,
        description="1 if hostname uses xn-- punycode encoding")
    homograph_risk: Optional[int] = Field(None, ge=0, le=1,
        description="1 if mixed-script / lookalike characters detected")
    special_char_ratio: Optional[float] = Field(None, ge=0, le=1,
        description="Ratio of special characters to URL length")
    digit_ratio_hostname: Optional[float] = Field(None, ge=0, le=1,
        description="Ratio of digits in the hostname")
    brand_similarity_max: Optional[float] = Field(None, ge=0, le=1,
        description="Max similarity (1 - normalized edit distance) to a top brand")
    brand_edit_distance_min: Optional[float] = Field(None, ge=0,
        description="Minimum Levenshtein distance to a top brand name")
    brand_in_hostname: Optional[int] = Field(None, ge=0, le=1,
        description="1 if a known brand token appears in the hostname")
    https_in_hostname: Optional[int] = Field(None, ge=0, le=1,
        description="1 if 'https' appears inside the hostname (deception trick)")
    special_char_count: Optional[float] = Field(None, ge=0,
        description="Count of special characters in the URL")
    login_keyword_count: Optional[float] = Field(None, ge=0,
        description="Count of login-related keywords in the URL")
    phishing_keyword_count: Optional[float] = Field(None, ge=0,
        description="Count of phishing-indicative keywords in the URL")
    brand_keyword_count: Optional[float] = Field(None, ge=0,
        description="Count of brand names in the URL")

    model_config = {"extra": "ignore"}


# ---------------------------------------------------------------------------
# Group B – WHOIS / Domain Features (9 features)
# ---------------------------------------------------------------------------

class WHOISFeatureSchema(BaseModel):
    """9 features from WHOIS domain registration data."""

    domain_age_days: Optional[float] = Field(None, description="Days since domain registration")
    domain_lifetime_days: Optional[float] = Field(None, description="expiry - registration in days")
    domain_registration_days_remaining: Optional[float] = Field(None, description="Days until expiry")
    has_whois: Optional[int] = Field(None, ge=0, le=1, description="1 if WHOIS record found")
    registrar_name: Optional[str] = Field(None, max_length=255)
    registrant_country: Optional[str] = Field(None, max_length=100)
    name_server_count: Optional[float] = Field(None, ge=0)
    whois_updated_days_ago: Optional[float] = Field(None)
    is_recently_registered: Optional[int] = Field(None, ge=0, le=1,
        description="1 if domain age < 30 days (strong phishing signal)")

    @model_validator(mode="after")
    def set_recently_registered(self) -> "WHOISFeatureSchema":
        if self.domain_age_days is not None and self.is_recently_registered is None:
            self.is_recently_registered = int(self.domain_age_days < 30)
        return self

    model_config = {"extra": "ignore"}


# ---------------------------------------------------------------------------
# Group C – SSL Features (8 features)
# ---------------------------------------------------------------------------

class SSLFeatureSchema(BaseModel):
    """8 features from SSL/TLS certificate inspection."""

    ssl_is_valid: Optional[int] = Field(None, ge=0, le=1)
    ssl_cert_age_days: Optional[float] = Field(None)
    ssl_days_until_expiry: Optional[float] = Field(None)
    ssl_issuer: Optional[str] = Field(None, max_length=255)
    ssl_issuer_org: Optional[str] = Field(None, max_length=255)
    ssl_tls_version: Optional[str] = Field(None, max_length=20)
    ssl_is_self_signed: Optional[int] = Field(None, ge=0, le=1)
    ssl_is_wildcard: Optional[int] = Field(None, ge=0, le=1)

    model_config = {"extra": "ignore"}


# ---------------------------------------------------------------------------
# Group D – HTML Content Features (11 features)
# ---------------------------------------------------------------------------

class HTMLFeatureSchema(BaseModel):
    """11 features extracted from the fetched HTML content."""

    form_count: Optional[float] = Field(None, ge=0)
    has_login_form: Optional[int] = Field(None, ge=0, le=1)
    password_field_count: Optional[float] = Field(None, ge=0)
    hidden_input_count: Optional[float] = Field(None, ge=0)
    hidden_iframe_count: Optional[float] = Field(None, ge=0)
    external_link_count: Optional[float] = Field(None, ge=0)
    internal_link_count: Optional[float] = Field(None, ge=0)
    script_count: Optional[float] = Field(None, ge=0)
    has_meta_refresh: Optional[int] = Field(None, ge=0, le=1)
    has_suspicious_redirect: Optional[int] = Field(None, ge=0, le=1)
    has_suspicious_keywords: Optional[int] = Field(None, ge=0, le=1,
        description="1 if page contains phishing-indicative keywords")

    model_config = {"extra": "ignore"}


# ---------------------------------------------------------------------------
# Group E – Threat Intelligence Features (12 features)
# ---------------------------------------------------------------------------

class ThreatIntelFeatureSchema(BaseModel):
    """12 features aggregated from VirusTotal, Google Safe Browsing, AbuseIPDB."""

    # VirusTotal (4)
    vt_malicious_count: Optional[float] = Field(None, ge=0)
    vt_suspicious_count: Optional[float] = Field(None, ge=0)
    vt_harmless_count: Optional[float] = Field(None, ge=0)
    vt_reputation_score: Optional[float] = Field(None)

    # Google Safe Browsing (3)
    gsb_is_unsafe: Optional[int] = Field(None, ge=0, le=1)
    gsb_threat_type: Optional[str] = Field(None, max_length=100)
    gsb_match_count: Optional[float] = Field(None, ge=0)

    # AbuseIPDB (5)
    abuseipdb_confidence_score: Optional[float] = Field(None, ge=0, le=100)
    abuseipdb_total_reports: Optional[float] = Field(None, ge=0)
    abuseipdb_isp: Optional[str] = Field(None, max_length=255)
    abuseipdb_country_code: Optional[str] = Field(None, max_length=2)
    abuseipdb_is_tor: Optional[int] = Field(None, ge=0, le=1)

    model_config = {"extra": "ignore"}


# ---------------------------------------------------------------------------
# Composite FeatureVector (all groups merged)
# ---------------------------------------------------------------------------

# Canonical ML column order (numeric features only, in training order)
# String columns (ssl_issuer, registrar_name, etc.) are excluded from the array.
ML_FEATURE_COLUMNS: list[str] = [
    # URL (22)
    "url_length", "hostname_length", "path_length", "query_length", "fragment_length",
    "dot_count", "hyphen_count", "underscore_count", "slash_count",
    "question_mark_count", "equal_sign_count", "percent_sign_count",
    "ampersand_count", "at_symbol_count",
    "has_https", "has_port", "has_ip_address", "subdomain_count",
    "path_depth", "query_param_count", "url_entropy", "digit_ratio",
    # WHOIS (6 numeric)
    "domain_age_days", "domain_lifetime_days", "domain_registration_days_remaining",
    "has_whois", "name_server_count", "is_recently_registered",
    # SSL (6 numeric)
    "ssl_is_valid", "ssl_cert_age_days", "ssl_days_until_expiry",
    "ssl_is_self_signed", "ssl_is_wildcard",
    # HTML (11)
    "form_count", "has_login_form", "password_field_count", "hidden_input_count",
    "hidden_iframe_count", "external_link_count", "internal_link_count",
    "script_count", "has_meta_refresh", "has_suspicious_redirect",
    "has_suspicious_keywords",
    # Threat Intel (8 numeric)
    "vt_malicious_count", "vt_suspicious_count", "vt_harmless_count",
    "vt_reputation_score", "gsb_is_unsafe", "gsb_match_count",
    "abuseipdb_confidence_score", "abuseipdb_total_reports", "abuseipdb_is_tor",
]


class FeatureVector(BaseModel):
    """
    Complete feature vector: all five groups merged into one flat model.

    This is the contract between the Feature Extraction Engine and the
    ML Inference Engine. Any field name change here requires a new trained
    model version.

    to_ml_array() returns a numpy array in ML_FEATURE_COLUMNS order,
    suitable for direct consumption by sklearn / XGBoost / LightGBM.
    NaN values are left as np.nan and must be imputed by the model's
    pre-processing pipeline (a fitted SimpleImputer is bundled with
    each saved model artifact).
    """

    # Metadata (not used by ML, but stored for explainability)
    url: str
    analysis_id: Optional[str] = None

    # Feature groups
    url_features: URLFeatureSchema = Field(default_factory=URLFeatureSchema)
    whois_features: WHOISFeatureSchema = Field(default_factory=WHOISFeatureSchema)
    ssl_features: SSLFeatureSchema = Field(default_factory=SSLFeatureSchema)
    html_features: HTMLFeatureSchema = Field(default_factory=HTMLFeatureSchema)
    threat_intel_features: ThreatIntelFeatureSchema = Field(
        default_factory=ThreatIntelFeatureSchema
    )

    def to_flat_dict(self) -> dict[str, Any]:
        """
        Merge all feature groups into a single flat dict.
        Keys are the raw field names from each sub-schema.
        """
        flat: dict[str, Any] = {"url": self.url, "analysis_id": self.analysis_id}
        for group in [
            self.url_features,
            self.whois_features,
            self.ssl_features,
            self.html_features,
            self.threat_intel_features,
        ]:
            flat.update(group.model_dump())
        return flat

    def to_ml_array(self) -> np.ndarray:
        """
        Return a 1-D numpy float64 array in ML_FEATURE_COLUMNS order.
        Missing values become np.nan (must be imputed by model pipeline).

        Returns:
            Shape (len(ML_FEATURE_COLUMNS),) array.
        """
        flat = self.to_flat_dict()
        values = [
            float(flat[col]) if flat.get(col) is not None else np.nan
            for col in ML_FEATURE_COLUMNS
        ]
        return np.array(values, dtype=np.float64)

    def to_ml_df(self) -> "pd.DataFrame":  # type: ignore[name-defined]
        """
        Return a single-row pandas DataFrame with named columns.
        Convenient for SHAP explainers which need feature names.
        """
        import pandas as pd
        return pd.DataFrame([self.to_ml_array()], columns=ML_FEATURE_COLUMNS)

    model_config = {"extra": "ignore"}
