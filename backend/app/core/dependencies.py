"""
PhishGuard – Dependency Injection
====================================
FastAPI dependencies for:
  - Async database session per request
  - Current authenticated user (from JWT)
  - Role-based access guards (require_admin, require_analyst)
  - Pagination parameters
  - Settings injection (overridable in tests)

Usage in endpoints:
    @router.get("/protected")
    async def endpoint(
        current_user: UserDep,
        db: AsyncSessionDep,
        settings: SettingsDep,
    ):
        ...

Architecture decisions:
  - get_db() uses an async generator (yield) so SQLAlchemy's session is
    closed after the response is sent, even if an exception occurs.
  - get_current_user() decodes the JWT and fetches the user from DB in one
    request cycle. The user object is NOT cached between requests.
  - Annotated[X, Depends(Y)] aliases (UserDep, AdminDep, etc.) keep endpoint
    signatures clean while preserving full type-checker visibility.
  - HTTPBearer() extracts the token from "Authorization: Bearer <token>".
    auto_error=False means missing auth returns None (not 401) so we can
    return custom error shapes via HTTPException.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import Settings, get_settings
from app.core.security import decode_access_token
from app.db.session import get_async_session
from app.models.user import User, UserRole

# ---------------------------------------------------------------------------
# Type aliases
# ---------------------------------------------------------------------------

AsyncSessionDep = Annotated[AsyncSession, Depends(get_async_session)]
SettingsDep = Annotated[Settings, Depends(get_settings)]

_bearer_scheme = HTTPBearer(auto_error=False)
BearerDep = Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)]


# ---------------------------------------------------------------------------
# Current user dependency
# ---------------------------------------------------------------------------

async def get_current_user(
    credentials: BearerDep,
    db: AsyncSessionDep,
):
    """
    Decode JWT and return the authenticated User ORM object.

    Raises:
        HTTPException 401 if token is missing, invalid, revoked, or user not found.
        HTTPException 403 if account is inactive or unverified.
    """
    from sqlalchemy import select
    from app.models.security import RevokedToken

    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not credentials:
        raise credentials_exception

    try:
        payload = decode_access_token(credentials.credentials)
        user_id_str: str = payload.get("sub", "")
        if not user_id_str:
            raise credentials_exception
        user_id = uuid.UUID(user_id_str)
    except (JWTError, ValueError):
        raise credentials_exception

    # ── JWT jti blacklist: reject tokens revoked before their natural expiry ──
    jti = payload.get("jti")
    if jti:
        revoked = (await db.execute(
            select(RevokedToken.id).where(RevokedToken.jti == jti)
        )).scalar_one_or_none()
        if revoked is not None:
            raise credentials_exception

    result = await db.execute(
        select(User)
        .options(
            selectinload(User.user_roles).selectinload(UserRole.role),
        )
        .where(User.id == user_id)
    )
    user = result.scalar_one_or_none()

    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended",
        )
    if not user.is_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email address not verified",
        )
    return user


UserDep = Annotated[User, Depends(get_current_user)]


# ---------------------------------------------------------------------------
# Optional current user (allows anonymous access)
# ---------------------------------------------------------------------------

async def get_current_user_optional(
    credentials: BearerDep,
    db: AsyncSessionDep,
):
    """Return the current user if authenticated, or None for anonymous access."""
    if not credentials:
        return None
    try:
        return await get_current_user(credentials, db)
    except HTTPException:
        return None


OptionalUserDep = Annotated[User | None, Depends(get_current_user_optional)]


# ---------------------------------------------------------------------------
# Role-based access guards
# ---------------------------------------------------------------------------

def require_role(*role_names: str):
    """
    Factory that returns a dependency requiring the user to have
    at least one of the specified roles.

    Usage:
        AdminGuard = Depends(require_role("admin"))
        AnalystGuard = Depends(require_role("admin", "analyst"))
    """
    async def _guard(current_user=Depends(get_current_user)):
        # current_user.user_roles is a list of UserRole rows; the role name
        # lives on the nested Role object (eager-loaded via selectinload in
        # get_current_user).
        user_roles = {ur.role.name for ur in current_user.user_roles if ur.role}
        if not user_roles.intersection(set(role_names)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of roles: {list(role_names)}",
            )
        return current_user
    return _guard


AdminDep = Annotated[object, Depends(require_role("admin"))]
AnalystDep = Annotated[object, Depends(require_role("admin", "analyst"))]


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

class PaginationParams:
    """Standard pagination: ?page=1&page_size=20"""

    def __init__(
        self,
        page: int = Query(default=1, ge=1, description="Page number (1-indexed)"),
        page_size: int = Query(default=20, ge=1, le=100, description="Items per page"),
    ) -> None:
        self.page = page
        self.page_size = page_size

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        return self.page_size


PaginationDep = Annotated[PaginationParams, Depends(PaginationParams)]


# ---------------------------------------------------------------------------
# CSRF protection (double-submit cookie) for cookie-authenticated endpoints
# ---------------------------------------------------------------------------

async def require_csrf(request: Request) -> None:
    """
    Enforce the double-submit CSRF pattern for state-changing requests that
    rely on cookies (e.g. POST /auth/refresh).

    The ``phishguard_csrf`` cookie is set at login/refresh; the SPA must echo
    its value in the ``X-CSRF-Token`` header. Values are compared in constant
    time. Requests authenticated with an Authorization header (Bearer) are
    immune to CSRF by design and bypass this check.

    Raises:
        HTTPException 403 when the token is missing or mismatched.
    """
    from app.core.security_utils import verify_csrf

    # Only cookie-authenticated requests are exposed to CSRF. Bearer-token
    # and body-token flows (non-browser API clients) bypass the check.
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return
    if "phishguard_refresh" not in request.cookies:
        return

    cookie_value = request.cookies.get("phishguard_csrf")
    header_value = request.headers.get("X-CSRF-Token")
    if not verify_csrf(cookie_value, header_value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed — include the X-CSRF-Token header",
        )


CSRFDep = Annotated[None, Depends(require_csrf)]


# ---------------------------------------------------------------------------
# API key authentication (programmatic access)
# ---------------------------------------------------------------------------

async def get_api_key(
    db: AsyncSessionDep,
    x_api_key: Annotated[str | None, Header()] = None,
):
    """
    Authenticate an ``X-API-Key`` header against the API key database.

    Returns the matching ``APIKey`` ORM object, or raises 401.

    Usage:
        async def endpoint(db: AsyncSessionDep, api_key: APIKeyDep):
            ...
    """
    if x_api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key — provide it in the X-API-Key header",
        )

    from sqlalchemy import select
    from app.core.security import hash_token
    from app.models.security import APIKey
    from datetime import datetime, timezone

    key_hash = hash_token(x_api_key.strip())
    api_key = (await db.execute(
        select(APIKey).where(APIKey.key_hash == key_hash)
    )).scalar_one_or_none()

    if api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )
    if not api_key.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API key is revoked",
        )
    if api_key.expires_at is not None:
        from app.services.soc_ops_service import as_utc
        if as_utc(api_key.expires_at) < datetime.now(timezone.utc):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="API key has expired",
            )

    # Track usage (best-effort; no flush needed for the response to succeed)
    api_key.last_used_at = datetime.now(timezone.utc)
    await db.flush()
    return api_key


APIKeyHeaderDep = Annotated[str | None, Header()]
APIKeyDep = Annotated[object, Depends(get_api_key)]
