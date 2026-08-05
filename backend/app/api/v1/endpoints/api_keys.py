"""
PhishGuard – API Key Management Endpoints (Phase 2)
=====================================================
Self-service and admin API-key management for programmatic access.

  POST   /api/v1/api-keys              – create a key (raw value returned once)
  GET    /api/v1/api-keys              – list my keys (prefix + metadata only)
  DELETE /api/v1/api-keys/{key_id}     – revoke my key
  GET    /api/v1/admin/api-keys        – admin: list all keys across users
  PATCH  /api/v1/admin/api-keys/{id}   – admin: activate / revoke a key

Keys are stored as SHA-256 hashes; the raw value is shown exactly once.
Authenticated programmatic access uses the ``X-API-Key`` header and is
validated by the ``get_api_key`` dependency (see app/core/dependencies.py).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.core.dependencies import AdminDep, AsyncSessionDep, UserDep
from app.core.security import api_key_prefix, generate_api_key
from app.models.security import APIKey
from app.models.user import User

router = APIRouter()


class APIKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128, description="Human-readable key name")
    scopes: list[str] | None = Field(
        None, description="e.g. ['analysis:submit'] — empty list means full access"
    )
    expires_in_days: int | None = Field(
        None, ge=1, le=3650, description="Optional expiry (days from now)"
    )


class APIKeyResponse(BaseModel):
    id: str
    name: str
    prefix: str
    scopes: list[str]
    is_active: bool
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime | None


class APIKeyCreatedResponse(APIKeyResponse):
    key: str
    warning: str = (
        "Store this key securely — it will not be shown again. "
        "Send it in the X-API-Key header."
    )


class APIKeyListResponse(BaseModel):
    items: list[APIKeyResponse]
    total: int


def _to_response(k: APIKey) -> APIKeyResponse:
    return APIKeyResponse(
        id=str(k.id),
        name=k.name,
        prefix=k.prefix,
        scopes=list(k.scopes or []),
        is_active=k.is_active,
        created_at=k.created_at,
        last_used_at=k.last_used_at,
        expires_at=k.expires_at,
    )


# ---------------------------------------------------------------------------
# Self-service
# ---------------------------------------------------------------------------

@router.post("", response_model=APIKeyCreatedResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    body: APIKeyCreateRequest,
    db: AsyncSessionDep,
    current_user: UserDep,
) -> APIKeyCreatedResponse:
    raw_key, key_hash = generate_api_key()
    expires_at = None
    if body.expires_in_days:
        expires_at = datetime.now(tz=timezone.utc) + timedelta(days=body.expires_in_days)

    key = APIKey(
        user_id=current_user.id,
        name=body.name,
        key_hash=key_hash,
        prefix=api_key_prefix(raw_key),
        scopes=body.scopes or [],
        expires_at=expires_at,
    )
    db.add(key)
    await db.commit()
    await db.refresh(key)

    return APIKeyCreatedResponse(**_to_response(key).model_dump(), key=raw_key)


@router.get("", response_model=APIKeyListResponse)
async def list_my_api_keys(
    db: AsyncSessionDep,
    current_user: UserDep,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> APIKeyListResponse:
    stmt = select(APIKey).where(APIKey.user_id == current_user.id)
    total = len((await db.execute(stmt)).scalars().all())
    rows = (await db.execute(
        stmt.order_by(APIKey.created_at.desc())
        .offset((page - 1) * page_size).limit(page_size)
    )).scalars().all()
    return APIKeyListResponse(items=[_to_response(k) for k in rows], total=total)


@router.delete("/{key_id}", status_code=status.HTTP_200_OK)
async def revoke_my_api_key(
    key_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: UserDep,
) -> dict[str, Any]:
    key = (await db.execute(
        select(APIKey).where(APIKey.id == key_id, APIKey.user_id == current_user.id)
    )).scalar_one_or_none()
    if key is None:
        raise HTTPException(status_code=404, detail="API key not found")
    key.is_active = False
    key.revoked_at = datetime.now(tz=timezone.utc)
    key.revocation_reason = "user_revoked"
    await db.commit()
    return {"message": "API key revoked"}


# ---------------------------------------------------------------------------
# Admin management
# ---------------------------------------------------------------------------

@router.get("/admin", response_model=APIKeyListResponse)
async def admin_list_api_keys(
    db: AsyncSessionDep,
    current_user: AdminDep,
    user_email: str | None = Query(None, description="Filter by owner email"),
    include_revoked: bool = Query(False),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> APIKeyListResponse:
    stmt = select(APIKey)
    if not include_revoked:
        stmt = stmt.where(APIKey.is_active == True)  # noqa: E712
    if user_email:
        stmt = stmt.join(User, User.id == APIKey.user_id).where(User.email.ilike(f"%{user_email}%"))
    total = len((await db.execute(stmt)).scalars().all())
    rows = (await db.execute(
        stmt.order_by(APIKey.created_at.desc())
        .offset((page - 1) * page_size).limit(page_size)
    )).scalars().all()
    return APIKeyListResponse(items=[_to_response(k) for k in rows], total=total)


@router.patch("/admin/{key_id}", response_model=APIKeyResponse)
async def admin_update_api_key(
    key_id: uuid.UUID,
    body: dict[str, Any],
    db: AsyncSessionDep,
    current_user: AdminDep,
) -> APIKeyResponse:
    key = (await db.execute(
        select(APIKey).where(APIKey.id == key_id)
    )).scalar_one_or_none()
    if key is None:
        raise HTTPException(status_code=404, detail="API key not found")

    if "is_active" in body:
        key.is_active = bool(body["is_active"])
        key.revoked_at = None if body["is_active"] else datetime.now(tz=timezone.utc)
        key.revocation_reason = None if body["is_active"] else "admin_revoked"
    if "name" in body:
        key.name = str(body["name"])
    if "scopes" in body:
        key.scopes = body["scopes"] or []
    await db.commit()
    await db.refresh(key)
    return _to_response(key)
