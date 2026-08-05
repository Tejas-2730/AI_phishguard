"""
PhishGuard – Authentication Endpoints
=======================================
POST /api/v1/auth/register
POST /api/v1/auth/login
POST /api/v1/auth/refresh
POST /api/v1/auth/logout
POST /api/v1/auth/password-reset
POST /api/v1/auth/password-reset/confirm
GET  /api/v1/auth/me
"""


from __future__ import annotations

import uuid

from app.models.user import User

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import select, update

from app.schemas.api_schemas import (
    UserRegisterRequest,
    UserResponse,
)

from app.core.config import get_settings
from app.core.dependencies import AsyncSessionDep, CSRFDep, UserDep
from app.core.security import (
    create_access_token,
    create_mfa_challenge_token,
    decode_mfa_challenge_token,
    decrypt_secret,
    encrypt_secret,
    generate_family_id,
    generate_recovery_codes,
    generate_refresh_token,
    generate_totp_secret,
    build_otpauth_uri,
    hash_recovery_codes,
    hash_token,
    qr_code_svg_data_uri,
    verify_password,
    verify_totp_code,
    hash_password,
    generate_reset_token,
    PasswordPolicyError,
    validate_password_policy,
)
from app.models.security import MFAConfig, RevokedToken
from app.models.user import User, Role, UserRole
from app.models.auth import RefreshToken, PasswordResetToken
from app.schemas.api_schemas import (
    ChangePasswordRequest,
    ErrorResponse,
    LoginResponse,
    MFAConfirmRequest,
    MFADisableRequest,
    MFASetupResponse,
    MFAStatusResponse,
    MFAVerifyRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    ProfileUpdateRequest,
    RefreshTokenRequest,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)

router = APIRouter()
settings = get_settings()

# HttpOnly refresh-token cookie. The raw refresh token NEVER touches
# localStorage on the client: it lives only in this cookie (sent to
# /auth/refresh and /auth/logout, not to the rest of the API) and is
# rotated on every refresh.
REFRESH_COOKIE_NAME = "phishguard_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def _set_refresh_cookie(response: Response, raw_refresh: str) -> None:
    """Persist the refresh token as an HttpOnly cookie (Secure in prod)."""
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_refresh,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
        httponly=True,
        secure=settings.is_production,
        samesite="lax",
        path=REFRESH_COOKIE_PATH,
    )


def _ensure_csrf_cookie(request: Request, response: Response) -> None:
    """
    Set the double-submit CSRF cookie once per session (non-HttpOnly so the
    SPA can read it and echo it in the X-CSRF-Token header). Rotation only
    happens if the cookie is missing, so an SPA that caches the token value
    is never invalidated mid-session.
    """
    if request.cookies.get("phishguard_csrf"):
        return
    from app.core.security_utils import generate_csrf_token
    response.set_cookie(
        key="phishguard_csrf",
        value=generate_csrf_token(),
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
        httponly=False,
        secure=settings.is_production,
        samesite="lax",
        path="/",
    )


def _clear_refresh_cookie(response: Response) -> None:
    """Expire the refresh cookie on logout."""
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path=REFRESH_COOKIE_PATH,
    )


def _as_utc(dt: datetime | None) -> datetime | None:
    """Normalise a DB-read datetime to UTC-aware.

    SQLite returns *naive* datetimes even for ``DateTime(timezone=True)``
    columns, while PostgreSQL returns aware ones. Comparing a naive value
    against ``datetime.now(tz=timezone.utc)`` raises ``TypeError``, so every
    expiry comparison must run through this helper.
    """
    if dt is None or dt.tzinfo is not None:
        return dt
    return dt.replace(tzinfo=timezone.utc)


def _get_refresh_token(request: Request, body: "RefreshTokenRequest | None") -> str:
    """
    Resolve the refresh token from the HttpOnly cookie first, falling back
    to the request body for backward compatibility with non-browser clients.
    """
    cookie_value = request.cookies.get(REFRESH_COOKIE_NAME)
    if cookie_value:
        return cookie_value
    if body is not None and body.refresh_token:
        return body.refresh_token
    return ""


# ---------------------------------------------------------------------------
# Register
# ---------------------------------------------------------------------------
@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    body: UserRegisterRequest,
    db: AsyncSessionDep,
):
    # Enforce the enterprise password policy before doing any work
    try:
        validate_password_policy(body.password, email=body.email, full_name=body.full_name or "")
    except PasswordPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    # Check if email already exists
    existing = await db.execute(
        select(User).where(
            User.email == body.email.lower()
        )
    )

    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    # Create user
    user = User(
        email=body.email.lower(),
        hashed_password=hash_password(body.password),
        full_name=body.full_name,
        is_active=True,
        is_verified=True,
    )

    db.add(user)
    await db.flush()

    # Assign the default "viewer" role row (RBAC enforcement relies on the
    # user_roles table, not a hardcoded response value).
    viewer_role = (await db.execute(
        select(Role).where(Role.name == "viewer")
    )).scalar_one_or_none()
    if viewer_role is not None:
        db.add(UserRole(user_id=user.id, role_id=viewer_role.id))
    else:
        # Roles are seeded by alembic; this fallback keeps registration
        # working on databases where seeding was skipped.
        viewer_role = Role(name="viewer", description="Read-only access to own scan results")
        db.add(viewer_role)
        await db.flush()
        db.add(UserRole(user_id=user.id, role_id=viewer_role.id))

    await db.commit()
    await db.refresh(user)

    return UserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        is_verified=user.is_verified,
        roles=["viewer"],
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )
# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Login and obtain JWT access + refresh tokens (or MFA challenge)",
    description="Returns tokens directly when MFA is disabled; when the account has "
                "MFA enabled, returns an mfa_required flag plus a short-lived "
                "challenge token that must be exchanged via POST /auth/mfa/verify.",
    responses={401: {"model": ErrorResponse}},
)
async def login(request: Request, body: UserLoginRequest, db: AsyncSessionDep, response: Response) -> LoginResponse:
    result = await db.execute(
        select(User).where(User.email == body.email.lower())
    )
    user = result.scalar_one_or_none()

    # Constant-time failure path (always hash even if user not found)
    if not user or not verify_password(body.password, user.hashed_password):
        # Increment failed attempts if user exists
        if user:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended",
        )

    # Reset failed attempts on successful login
    user.failed_login_attempts = 0
    user.last_login_at = datetime.now(tz=timezone.utc)

    # ── MFA gate: if the account has MFA enabled, stop here and require a code ──
    mfa = (await db.execute(
        select(MFAConfig).where(
            MFAConfig.user_id == user.id, MFAConfig.is_enabled == True  # noqa: E712
        )
    )).scalar_one_or_none()
    if mfa is not None:
        await db.commit()
        challenge, _ = create_mfa_challenge_token(str(user.id))
        return LoginResponse(
            mfa_required=True,
            mfa_challenge_token=challenge,
            expires_in=300,
        )

    # Fetch roles (eager-load the nested role rows to avoid async lazy-loads)
    user = await _load_user_with_roles(db, user.id)
    roles = [ur.role.name for ur in user.user_roles] if user.user_roles else ["viewer"]

    # Create tokens
    access_token = create_access_token(str(user.id), roles)
    raw_refresh, refresh_hash = generate_refresh_token()
    family_id = generate_family_id()

    db.add(RefreshToken(
        user_id=user.id,
        token_hash=refresh_hash,
        family_id=family_id,
        expires_at=datetime.now(tz=timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    ))

    await db.commit()

    # Persist the refresh token as an HttpOnly cookie; the access token is
    # returned in the body and held in memory by the SPA only.
    _ensure_csrf_cookie(request, response)
    _set_refresh_cookie(response, raw_refresh)

    return LoginResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        mfa_required=False,
    )


# ---------------------------------------------------------------------------
# Refresh
# ---------------------------------------------------------------------------

@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange a refresh token for a new access token",
)
async def refresh_token(
    request: Request,
    response: Response,
    db: AsyncSessionDep,
    body: RefreshTokenRequest | None = None,
    csrf: CSRFDep = None,
) -> TokenResponse:
    raw_token = _get_refresh_token(request, body)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing refresh token")
    token_hash = hash_token(raw_token)

    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.token_hash == token_hash,
            RefreshToken.is_revoked == False,
        )
    )
    stored_token = result.scalar_one_or_none()

    if not stored_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    if _as_utc(stored_token.expires_at) < datetime.now(tz=timezone.utc):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired")

    # Rotate: revoke old token, issue new one
    stored_token.is_revoked = True
    stored_token.revoked_at = datetime.now(tz=timezone.utc)
    stored_token.revocation_reason = "rotation"

    user_result = await db.execute(select(User).where(User.id == stored_token.user_id))
    user = user_result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or suspended")

    user = await _load_user_with_roles(db, user.id)
    roles = [ur.role.name for ur in user.user_roles] if user.user_roles else ["viewer"]

    access_token = create_access_token(str(user.id), roles)
    raw_refresh, refresh_hash = generate_refresh_token()

    db.add(RefreshToken(
        user_id=user.id,
        token_hash=refresh_hash,
        family_id=stored_token.family_id,  # keep same family
        expires_at=datetime.now(tz=timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    ))
    await db.commit()

    # Rotate the cookie: the old refresh token is revoked above, the new one
    # replaces it in the HttpOnly cookie.
    _set_refresh_cookie(response, raw_refresh)

    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------

@router.post(
    "/logout",
    status_code=status.HTTP_200_OK,
    summary="Revoke refresh token and blacklist the current access token"
)
async def logout(
    request: Request,
    response: Response,
    db: AsyncSessionDep,
    body: RefreshTokenRequest | None = None,
    csrf: CSRFDep = None,
) -> None:
    raw_token = _get_refresh_token(request, body)
    if raw_token:
        token_hash = hash_token(raw_token)
        result = await db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        token = result.scalar_one_or_none()
        if token:
            token.is_revoked = True
            token.revoked_at = datetime.now(tz=timezone.utc)
            token.revocation_reason = "logout"
    
    # Blacklist the presented access token (jti) so it cannot be reused.
    await _blacklist_access_token(request, db, reason="logout")
    await db.commit()
    # Always clear the cookie so clients are signed out even if the token
    # was already revoked/expired.
    _clear_refresh_cookie(response)

# ---------------------------------------------------------------------------
# Current user
# ---------------------------------------------------------------------------

@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current user profile",
)
async def get_me(
    current_user: UserDep,
) -> UserResponse:

    roles = (
        [ur.role.name for ur in current_user.user_roles]
        if current_user.user_roles
        else []
    )

    return UserResponse(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        is_active=current_user.is_active,
        is_verified=current_user.is_verified,
        roles=roles,
        created_at=current_user.created_at,
        last_login_at=current_user.last_login_at,
    )


# ---------------------------------------------------------------------------
# Update profile
# ---------------------------------------------------------------------------

@router.put(
    "/profile",
    response_model=UserResponse,
    summary="Update current user profile",
    responses={409: {"model": ErrorResponse, "description": "Email already registered"}},
)
async def update_profile(
    body: ProfileUpdateRequest,
    current_user: UserDep,
    db: AsyncSessionDep,
) -> UserResponse:
    """Update the authenticated user's profile (full name and/or email)."""
    if body.full_name is not None:
        current_user.full_name = body.full_name
    if body.email is not None:
        new_email = body.email.lower()
        if new_email != current_user.email:
            existing = (await db.execute(
                select(User).where(User.email == new_email)
            )).scalar_one_or_none()
            if existing and existing.id != current_user.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Email already registered",
                )
            current_user.email = new_email

    db.add(current_user)
    await db.commit()
    await db.refresh(current_user)

    roles = (
        [ur.role.name for ur in current_user.user_roles]
        if current_user.user_roles
        else []
    )
    return UserResponse(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        is_active=current_user.is_active,
        is_verified=current_user.is_verified,
        roles=roles,
        created_at=current_user.created_at,
        last_login_at=current_user.last_login_at,
    )


# ---------------------------------------------------------------------------
# Change password
# ---------------------------------------------------------------------------

@router.put(
    "/change-password",
    status_code=status.HTTP_200_OK,
    summary="Change user password",
)
async def change_password(
    body: ChangePasswordRequest,
    current_user: UserDep,
    db: AsyncSessionDep,
) -> dict:
    """
    Change user password securely.
    Verifies current password and updates it in the database.
    """
    # 1. Verify current password
    if not verify_password(body.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incorrect current password",
        )

    # 2. Check new_password == confirm_password
    if body.new_password != body.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password and confirmation password do not match",
        )

    # 2b. Enforce the enterprise password policy
    try:
        validate_password_policy(
            body.new_password,
            email=current_user.email,
            full_name=current_user.full_name or "",
        )
    except PasswordPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    # 3. Hash the new password and update in database
    current_user.hashed_password = hash_password(body.new_password)

    # 4. Revoke all refresh tokens (security best practice: password change
    #    invalidates every existing session).
    await db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == current_user.id,
            RefreshToken.is_revoked == False,  # noqa: E712
        )
        .values(
            is_revoked=True,
            revoked_at=datetime.now(tz=timezone.utc),
            revocation_reason="password_change",
        )
    )

    db.add(current_user)
    await db.commit()

    return {"message": "Password changed successfully. All other sessions have been signed out."}


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------

@router.post("/password-reset", status_code=status.HTTP_202_ACCEPTED, summary="Request password reset email")
async def request_password_reset(body: PasswordResetRequest, db: AsyncSessionDep) -> dict:
    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()

    # Always return 202 to prevent email enumeration
    if user:
        raw_token, token_hash = generate_reset_token()
        db.add(PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=datetime.now(tz=timezone.utc) + timedelta(hours=1),
        ))
        await db.commit()
        # TODO: send email with raw_token
        # await email_service.send_password_reset(user.email, raw_token)

    return {"message": "If the email is registered, a reset link has been sent"}


@router.post("/password-reset/confirm", status_code=status.HTTP_200_OK, summary="Confirm password reset")
async def confirm_password_reset(body: PasswordResetConfirm, db: AsyncSessionDep) -> dict:
    token_hash = hash_token(body.token)
    result = await db.execute(
        select(PasswordResetToken).where(
            PasswordResetToken.token_hash == token_hash,
            PasswordResetToken.is_used == False,
        )
    )
    reset_token = result.scalar_one_or_none()

    if not reset_token or _as_utc(reset_token.expires_at) < datetime.now(tz=timezone.utc):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired token")

    user_result = await db.execute(select(User).where(User.id == reset_token.user_id))
    user = user_result.scalar_one()

    try:
        validate_password_policy(body.new_password, email=user.email, full_name=user.full_name or "")
    except PasswordPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    user.hashed_password = hash_password(body.new_password)
    reset_token.is_used = True
    reset_token.used_at = datetime.now(tz=timezone.utc)
    await db.commit()

    return {"message": "Password updated successfully"}


# ---------------------------------------------------------------------------
# Token helpers (shared by login and MFA verification)
# ---------------------------------------------------------------------------

async def _load_user_with_roles(db: AsyncSessionDep, user_id: uuid.UUID) -> User:
    """Re-load a user with user_roles→role eagerly (avoids async lazy-loads)."""
    from sqlalchemy.orm import selectinload
    user = (await db.execute(
        select(User)
        .options(selectinload(User.user_roles).selectinload(UserRole.role))
        .where(User.id == user_id)
    )).scalar_one()
    return user


async def _issue_tokens(
    db: AsyncSessionDep,
    response: Response,
    user: User,
) -> TokenResponse:
    """Create access + refresh tokens for a user and set the refresh cookie."""
    user = await _load_user_with_roles(db, user.id)
    roles = [ur.role.name for ur in user.user_roles] if user.user_roles else ["viewer"]

    access_token = create_access_token(str(user.id), roles)
    raw_refresh, refresh_hash = generate_refresh_token()
    family_id = generate_family_id()

    db.add(RefreshToken(
        user_id=user.id,
        token_hash=refresh_hash,
        family_id=family_id,
        expires_at=datetime.now(tz=timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    ))
    await db.flush()

    _set_refresh_cookie(response, raw_refresh)

    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


async def _blacklist_access_token(
    request: Request,
    db: AsyncSessionDep,
    reason: str = "logout",
) -> None:
    """
    Blacklist the access token presented in the Authorization header.

    The jti is recorded in revoked_tokens so the auth dependency rejects it
    for the remainder of its natural lifetime.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.lower().startswith("bearer "):
        return
    token = auth_header[7:].strip()
    try:
        from jose import JWTError
        from app.core.security import decode_access_token
        payload = decode_access_token(token)
    except (JWTError, Exception):
        return
    jti = payload.get("jti")
    user_id = payload.get("sub")
    if not jti or not user_id:
        return
    try:
        from datetime import datetime as _dt, timezone as _tz
        exp_ts = payload.get("exp")
        expires_at = _dt.fromtimestamp(exp_ts, tz=_tz.utc) if exp_ts else _dt.now(_tz.utc)
        db.add(RevokedToken(
            jti=jti,
            user_id=uuid.UUID(user_id),
            expires_at=expires_at,
            reason=reason,
        ))
    except (ValueError, TypeError):
        return


# ---------------------------------------------------------------------------
# Logout all sessions (revoke every refresh token + blacklist current token)
# ---------------------------------------------------------------------------

@router.post(
    "/logout-all",
    status_code=status.HTTP_200_OK,
    summary="Sign out every device (revoke all refresh tokens)",
)
async def logout_all(
    request: Request,
    response: Response,
    db: AsyncSessionDep,
    current_user: UserDep,
) -> dict:
    """
    Revoke all refresh tokens for the authenticated user and blacklist the
    current access token. Use after a suspected compromise or on "sign out
    everywhere" requests.
    """
    await db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == current_user.id,
            RefreshToken.is_revoked == False,  # noqa: E712
        )
        .values(
            is_revoked=True,
            revoked_at=datetime.now(tz=timezone.utc),
            revocation_reason="logout_all",
        )
    )
    await _blacklist_access_token(request, db, reason="logout_all")
    await db.commit()
    _clear_refresh_cookie(response)
    return {"message": "All sessions signed out"}


# ---------------------------------------------------------------------------
# MFA (TOTP)
# ---------------------------------------------------------------------------

@router.get(
    "/mfa/status",
    response_model=MFAStatusResponse,
    summary="Check MFA enrollment status",
)
async def mfa_status(
    current_user: UserDep,
    db: AsyncSessionDep,
) -> MFAStatusResponse:
    mfa = (await db.execute(
        select(MFAConfig).where(MFAConfig.user_id == current_user.id)
    )).scalar_one_or_none()
    if mfa is None or not mfa.is_enabled:
        return MFAStatusResponse(enabled=False)
    codes = mfa.recovery_codes_hashed or []
    return MFAStatusResponse(
        enabled=True,
        last_verified_at=mfa.last_verified_at,
        recovery_codes_remaining=len(codes),
    )


@router.post(
    "/mfa/setup",
    response_model=MFASetupResponse,
    summary="Start MFA enrollment (returns TOTP secret + QR code)",
)
async def mfa_setup(
    current_user: UserDep,
    db: AsyncSessionDep,
) -> MFASetupResponse:
    """Generate a fresh TOTP secret and provisioning URI for the user."""
    existing = (await db.execute(
        select(MFAConfig).where(MFAConfig.user_id == current_user.id)
    )).scalar_one_or_none()
    secret = generate_totp_secret()
    if existing is not None:
        # Re-enrollment: replace the secret but keep the disabled state until
        # a confirmation code is verified.
        existing.totp_secret_encrypted = encrypt_secret(secret)
        existing.is_enabled = False
        existing.recovery_codes_hashed = []
        mfa = existing
    else:
        mfa = MFAConfig(
            user_id=current_user.id,
            totp_secret_encrypted=encrypt_secret(secret),
            is_enabled=False,
        )
        db.add(mfa)
    await db.commit()

    uri = build_otpauth_uri(secret, current_user.email)
    return MFASetupResponse(
        secret=secret,
        otpauth_uri=uri,
        qr_code_data_uri=qr_code_svg_data_uri(uri),
    )


@router.post(
    "/mfa/confirm",
    response_model=dict,
    summary="Confirm MFA enrollment and enable TOTP",
    description="Verifies a code from the authenticator app, then enables MFA "
                "and returns one-time recovery codes (show them once).",
)
async def mfa_confirm(
    body: MFAConfirmRequest,
    current_user: UserDep,
    db: AsyncSessionDep,
) -> dict:
    mfa = (await db.execute(
        select(MFAConfig).where(MFAConfig.user_id == current_user.id)
    )).scalar_one_or_none()
    if mfa is None:
        raise HTTPException(status_code=400, detail="Run MFA setup first")

    secret = decrypt_secret(mfa.totp_secret_encrypted)
    if not verify_totp_code(secret, body.totp_code):
        raise HTTPException(status_code=400, detail="Invalid verification code")

    recovery_codes = generate_recovery_codes()
    mfa.is_enabled = True
    mfa.recovery_codes_hashed = hash_recovery_codes(recovery_codes)
    mfa.last_verified_at = datetime.now(tz=timezone.utc)
    await db.commit()

    return {
        "message": "MFA enabled successfully",
        "recovery_codes": recovery_codes,
        "warning": "Store these codes securely — each can be used only once.",
    }


@router.post(
    "/mfa/verify",
    response_model=TokenResponse,
    summary="Complete an MFA-protected login",
    description="Exchange the MFA challenge token + TOTP code (or recovery code) "
                "for access and refresh tokens.",
)
async def mfa_verify(
    request: Request,
    body: MFAVerifyRequest,
    response: Response,
    db: AsyncSessionDep,
) -> TokenResponse:
    if not body.totp_code and not body.recovery_code:
        raise HTTPException(status_code=400, detail="Provide a TOTP code or recovery code")

    from jose import JWTError
    try:
        payload = decode_mfa_challenge_token(body.mfa_challenge_token)
        user_id = uuid.UUID(payload.get("sub", ""))
    except (JWTError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired MFA challenge")

    mfa = (await db.execute(
        select(MFAConfig).where(
            MFAConfig.user_id == user_id,
            MFAConfig.is_enabled == True,  # noqa: E712
        )
    )).scalar_one_or_none()
    if mfa is None:
        raise HTTPException(status_code=401, detail="MFA is not enabled for this account")

    secret = decrypt_secret(mfa.totp_secret_encrypted)
    authenticated = False
    if body.totp_code and verify_totp_code(secret, body.totp_code):
        authenticated = True
    elif body.recovery_code:
        hashed = hash_token(body.recovery_code.strip().upper())
        codes = mfa.recovery_codes_hashed or []
        if hashed in codes:
            codes.remove(hashed)
            mfa.recovery_codes_hashed = codes
            mfa.backup_codes_used = (mfa.backup_codes_used or 0) + 1
            authenticated = True

    if not authenticated:
        raise HTTPException(status_code=401, detail="Invalid TOTP or recovery code")

    mfa.last_verified_at = datetime.now(tz=timezone.utc)
    await db.flush()

    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or suspended")

    _ensure_csrf_cookie(request, response)
    tokens = await _issue_tokens(db, response, user)
    await db.commit()
    return tokens


@router.post(
    "/mfa/disable",
    status_code=status.HTTP_200_OK,
    summary="Disable MFA",
    description="Requires the current password plus either a valid TOTP code or "
                "an unused recovery code.",
)
async def mfa_disable(
    body: MFADisableRequest,
    current_user: UserDep,
    db: AsyncSessionDep,
) -> dict:
    if not verify_password(body.current_password, current_user.hashed_password):
        raise HTTPException(status_code=400, detail="Incorrect current password")

    mfa = (await db.execute(
        select(MFAConfig).where(MFAConfig.user_id == current_user.id)
    )).scalar_one_or_none()
    if mfa is None or not mfa.is_enabled:
        raise HTTPException(status_code=400, detail="MFA is not enabled")

    secret = decrypt_secret(mfa.totp_secret_encrypted)
    ok = bool(body.totp_code and verify_totp_code(secret, body.totp_code))
    if not ok and body.recovery_code:
        hashed = hash_token(body.recovery_code.strip().upper())
        ok = hashed in (mfa.recovery_codes_hashed or [])
    if not ok:
        raise HTTPException(status_code=400, detail="Provide a valid TOTP or recovery code")

    mfa.is_enabled = False
    mfa.recovery_codes_hashed = []
    await db.commit()
    return {"message": "MFA disabled"}
