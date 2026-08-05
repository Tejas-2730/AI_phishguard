from __future__ import annotations

from typing import Annotated

import uuid

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy.orm import Session

from src.database.database import get_db
from src.core.security import decode_access_token
from src.database.models import User
from src.database.repositories.analysis_repository import AnalysisRepository
from src.database.repositories.auth_repository import RefreshTokenRepository, UserRepository
from src.models.inference.predictor import PhishGuardPredictor
from src.services.auth_service import AuthService
from src.services.analysis_service import AnalysisService
from src.services.dashboard_service import DashboardService
from src.services.website_intelligence import (
    DNSService,
    DomainService,
    GeoIPService,
    HTTPService,
    IPService,
    ReportDataService,
    SecurityService,
    SSLService,
    WebsiteAnalysisService,
    WhoisService,
)
from sqlalchemy import select

from functools import lru_cache


def get_analysis_repository(db: Session = Depends(get_db)) -> AnalysisRepository:
    return AnalysisRepository(db)


def get_user_repository(db: Session = Depends(get_db)) -> UserRepository:
    return UserRepository(db)


def get_refresh_token_repository(db: Session = Depends(get_db)) -> RefreshTokenRepository:
    return RefreshTokenRepository(db)


def get_auth_service(
    db: Session = Depends(get_db),
) -> AuthService:
    return AuthService(UserRepository(db), RefreshTokenRepository(db))


def get_domain_service() -> DomainService:
    return DomainService()


def get_ip_service() -> IPService:
    return IPService()


def get_geoip_service() -> GeoIPService:
    return GeoIPService()


def get_dns_service() -> DNSService:
    return DNSService()


def get_ssl_service() -> SSLService:
    return SSLService()


def get_whois_service() -> WhoisService:
    return WhoisService()


def get_http_service() -> HTTPService:
    return HTTPService()


def get_security_service() -> SecurityService:
    return SecurityService()


def get_report_data_service() -> ReportDataService:
    return ReportDataService()


def get_website_analysis_service(
    domain_service: DomainService = Depends(get_domain_service),
    ip_service: IPService = Depends(get_ip_service),
    geoip_service: GeoIPService = Depends(get_geoip_service),
    dns_service: DNSService = Depends(get_dns_service),
    ssl_service: SSLService = Depends(get_ssl_service),
    whois_service: WhoisService = Depends(get_whois_service),
    http_service: HTTPService = Depends(get_http_service),
    security_service: SecurityService = Depends(get_security_service),
    report_data_service: ReportDataService = Depends(get_report_data_service),
) -> WebsiteAnalysisService:
    return WebsiteAnalysisService(
        domain_service=domain_service,
        ip_service=ip_service,
        geoip_service=geoip_service,
        dns_service=dns_service,
        ssl_service=ssl_service,
        whois_service=whois_service,
        http_service=http_service,
        security_service=security_service,
        report_data_service=report_data_service,
    )


def get_analysis_service(
    analysis_repository: AnalysisRepository = Depends(get_analysis_repository),
    website_analysis_service: WebsiteAnalysisService = Depends(get_website_analysis_service),
) -> AnalysisService:
    return AnalysisService(analysis_repository, website_analysis_service)


@lru_cache
def get_predictor() -> PhishGuardPredictor:
    return PhishGuardPredictor()


def get_dashboard_service(
    analysis_repository: AnalysisRepository = Depends(get_analysis_repository),
) -> DashboardService:
    return DashboardService(analysis_repository)


bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        uuid.UUID(str(user_id))
    except (JWTError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    user = db.scalar(select(User).where(User.id == str(user_id)))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is suspended")
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return current_user


CurrentUserDep = Annotated[User, Depends(get_current_user)]
AdminUserDep = Annotated[User, Depends(require_admin)]