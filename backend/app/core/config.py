"""
PhishGuard – Application Settings
===================================
All configuration is driven by environment variables, loaded via
Pydantic v2 BaseSettings.

Precedence (highest → lowest):
  1. Environment variables          (docker-compose / K8s secrets)
  2. .env file (dev only)           (never committed to git)
  3. Field defaults                 (safe for local development)

Secret fields (DATABASE_URL, SECRET_KEY, API keys) have no defaults
and will raise a ValidationError at startup if unset, which is the
desired behaviour – fail fast rather than run with missing credentials.

Architecture decisions:
  - model_config = SettingsConfigDict(env_prefix="PHISHGUARD_") means
    every env var is prefixed:  PHISHGUARD_DATABASE_URL, PHISHGUARD_SECRET_KEY
    This namespaces our vars so they don't collide with OS/system vars.
  - @cached_property get_settings() is module-level so the Settings object
    is constructed once per process. FastAPI dependencies call get_settings()
    rather than instantiating Settings() directly, enabling easy test overrides
    via dependency_overrides.
  - CORS origins are stored as a JSON list string so they can be injected
    as a single env var:
      PHISHGUARD_CORS_ORIGINS='["http://localhost:5173","https://app.domain.com"]'
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from pydantic import AnyHttpUrl, PostgresDsn, RedisDsn, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PHISHGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ------------------------------------------------------------------
    # Application
    # ------------------------------------------------------------------
    APP_NAME: str = "PhishGuard API"
    APP_VERSION: str = "1.0.0"
    DESCRIPTION: str = "AI-Based Phishing Website Detection Framework"
    DEBUG: bool = False
    ENVIRONMENT: str = "production"     # development | staging | production

    # ------------------------------------------------------------------
    # Security
    # ------------------------------------------------------------------
    SECRET_KEY: str                     # no default – must be set
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    BCRYPT_ROUNDS: int = 12

    # ------------------------------------------------------------------
    # Database
    # ------------------------------------------------------------------
    DATABASE_URL: str
    DATABASE_POOL_SIZE: int = 10
    DATABASE_MAX_OVERFLOW: int = 20
    DATABASE_ECHO: bool = False

    # Sync URL for Alembic (uses psycopg2 not asyncpg)
    DATABASE_URL_SYNC: str = ""         # auto-derived below if empty

    @model_validator(mode="after")
    def derive_sync_url(self) -> "Settings":
        if not self.DATABASE_URL_SYNC:
            db_url_str = str(self.DATABASE_URL)
            if "sqlite" in db_url_str:
                self.DATABASE_URL_SYNC = db_url_str.replace("sqlite+aiosqlite://", "sqlite://")
            else:
                self.DATABASE_URL_SYNC = db_url_str.replace(
                    "postgresql+asyncpg://", "postgresql+psycopg2://"
                )
        return self

    # ------------------------------------------------------------------
    # Redis
    # ------------------------------------------------------------------
    REDIS_URL: RedisDsn = "redis://localhost:6379/0"  # type: ignore[assignment]
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/2"

    # ------------------------------------------------------------------
    # ML inference service (optional – falls back to in-process)
    # ------------------------------------------------------------------
    ML_SERVICE_URL: str = ""                        # e.g. http://ml:8001
    ML_PREDICTION_CACHE_TTL_SECONDS: int = 3600     # Redis prediction cache TTL

    # ------------------------------------------------------------------
    # Redis cache TTLs (seconds)
    # ------------------------------------------------------------------
    API_CACHE_TTL_SECONDS: int = 60                 # dashboard/aggregate endpoints
    THREAT_INTEL_CACHE_TTL_SECONDS: int = 21600     # 6 h – VT/GSB/AbuseIPDB lookups
    SESSION_CACHE_TTL_SECONDS: int = 3600           # WebSocket session registry

    # ------------------------------------------------------------------
    # CORS
    # ------------------------------------------------------------------
    CORS_ORIGINS: list[AnyHttpUrl | str] = [
        "http://localhost:5173",
        "http://localhost:3000",
    ]

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors(cls, v: Any) -> list[str]:
        if isinstance(v, str):
            import json
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return [origin.strip() for origin in v.split(",")]
        return v

    CORS_ALLOW_CREDENTIALS: bool = True
    CORS_ALLOW_METHODS: list[str] = [
        "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"
    ]

    # Hosts allowed by TrustedHostMiddleware (protects against host-header
    # injection / DNS rebinding). Set to empty list "[]" to disable the
    # check. IMPORTANT: in production, include your real deployment domain,
    # e.g. ["localhost","127.0.0.1","app.phishguard.io","backend"].
    # The "testserver" entry keeps httpx TestClient-based tests working.
    TRUSTED_HOSTS: list[str] = [
        "localhost",
        "127.0.0.1",
        "testserver",
    ]

    @field_validator("TRUSTED_HOSTS", mode="before")
    @classmethod
    def parse_trusted_hosts(cls, v: Any) -> list[str]:
        """Accept a JSON-array string, a comma-separated string, or a list."""
        if isinstance(v, str):
            import json
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return [host.strip() for host in v.split(",") if host.strip()]
        return v
    CORS_ALLOW_HEADERS: list[str] = [
        "Accept", "Accept-Language", "Content-Language", "Content-Type",
        "Authorization", "X-Requested-With", "X-CSRF-Token"
    ]

    # ------------------------------------------------------------------
    # API Rate limiting
    # ------------------------------------------------------------------
    # Distributed (Redis) fixed-window limiter, per-IP, per minute.
    RATE_LIMIT_PER_MINUTE: int = 60

    # ------------------------------------------------------------------
    # Threat Intelligence API Keys
    # ------------------------------------------------------------------
    VIRUSTOTAL_API_KEY: str = ""
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""

    # ------------------------------------------------------------------
    # Feature extraction timeouts (seconds)
    # ------------------------------------------------------------------
    WHOIS_TIMEOUT: int = 5
    SSL_TIMEOUT: int = 5
    HTML_FETCH_TIMEOUT: int = 10
    THREAT_INTEL_TIMEOUT: int = 12

    # ------------------------------------------------------------------
    # ML model paths (relative to project root)
    # ------------------------------------------------------------------
    MODELS_DIR: str = "models"
    RF_MODEL_PATH: str = "models/random_forest/rf_model.joblib"
    XGB_MODEL_PATH: str = "models/xgboost/xgb_model.joblib"
    DNN_MODEL_PATH: str = "models/dnn/dnn_best.keras"
    DNN_SCALER_PATH: str = "models/dnn/dnn_scaler.joblib"
    ENSEMBLE_META_PATH: str = "models/ensemble/meta_learner.joblib"

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"    # json | text

    # ------------------------------------------------------------------
    # Pagination defaults
    # ------------------------------------------------------------------
    DEFAULT_PAGE_SIZE: int = 20
    MAX_PAGE_SIZE: int = 100

    # ------------------------------------------------------------------
    # File storage
    # ------------------------------------------------------------------
    UPLOAD_DIR: str = "uploads"
    MAX_UPLOAD_SIZE_MB: int = 10
    REPORTS_DIR: str = "reports"

    # ------------------------------------------------------------------
    # Email (optional – for password reset)
    # ------------------------------------------------------------------
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    EMAIL_FROM: str = "noreply@phishguard.ai"

    @property
    def is_development(self) -> bool:
        return self.ENVIRONMENT == "development"

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def database_url_str(self) -> str:
        return str(self.DATABASE_URL)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Return the cached Settings singleton.

    In tests, override with:
        app.dependency_overrides[get_settings] = lambda: Settings(...)
    """
    return Settings()
