from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status

from src.api.schemas import (
    AuthResponse,
    ChangePasswordRequest,
    CurrentUserResponse,
    LoginRequest,
    ProfileUpdateRequest,
    RefreshTokenRequest,
    RegisterRequest,
)
from src.core.security import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    REFRESH_TOKEN_EXPIRE_DAYS,
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
)
from src.database.models import User
from src.database.repositories.auth_repository import RefreshTokenRepository, UserRepository


class AuthService:
    def __init__(
        self,
        user_repository: UserRepository,
        refresh_token_repository: RefreshTokenRepository,
    ) -> None:
        self.user_repository = user_repository
        self.refresh_token_repository = refresh_token_repository

    def _build_user_response(self, user: User) -> CurrentUserResponse:
        return CurrentUserResponse(
            id=user.id,
            full_name=user.full_name,
            email=user.email,
            role=user.role,
            roles=[user.role],
            created_at=user.created_at,
        )

    @staticmethod
    def _ensure_utc(value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    def _issue_tokens(self, user: User) -> AuthResponse:
        access_token = create_access_token(user.id, user.email, user.role)
        refresh_token = create_refresh_token(user.id)
        refresh_payload = decode_refresh_token(refresh_token)
        expires_at = datetime.fromtimestamp(refresh_payload["exp"], tz=timezone.utc)
        self.refresh_token_repository.create(
            user_id=user.id,
            refresh_token=hash_token(refresh_token),
            expires_at=expires_at,
        )
        self.refresh_token_repository.db.commit()
        return AuthResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="bearer",
            expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            user=self._build_user_response(user),
        )

    def register(self, request: RegisterRequest) -> AuthResponse:
        if self.user_repository.get_by_email(request.email):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")
        validate_password_strength(request.password)
        if request.password != request.confirm_password:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Passwords do not match")
        user = self.user_repository.create(
            full_name=request.full_name,
            email=request.email,
            password_hash=hash_password(request.password),
            role="USER",
            is_active=True,
            is_verified=True,
        )
        self.user_repository.db.commit()
        return self._issue_tokens(user)

    def login(self, request: LoginRequest) -> AuthResponse:
        user = self.user_repository.get_by_email(request.email)
        if not user or not verify_password(request.password, user.password_hash):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is suspended")
        return self._issue_tokens(user)

    def refresh(self, request: RefreshTokenRequest) -> AuthResponse:
        try:
            payload = decode_refresh_token(request.refresh_token)
        except Exception:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

        token_record = self.refresh_token_repository.get_active(hash_token(request.refresh_token))
        if not token_record:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")
        if self._ensure_utc(token_record.expires_at) < datetime.now(timezone.utc):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired")

        user_id = payload.get("sub")
        user = self.user_repository.get_by_id(user_id)
        if not user or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or suspended")

        self.refresh_token_repository.revoke(hash_token(request.refresh_token))
        self.refresh_token_repository.db.commit()
        return self._issue_tokens(user)

    def logout(self, request: RefreshTokenRequest) -> None:
        self.refresh_token_repository.revoke(hash_token(request.refresh_token))
        self.refresh_token_repository.db.commit()

    def get_me(self, user: User) -> CurrentUserResponse:
        return self._build_user_response(user)

    def update_profile(self, user: User, request: ProfileUpdateRequest) -> CurrentUserResponse:
        existing = self.user_repository.get_by_email(request.email) if request.email else None
        if existing and existing.id != user.id:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")
        updated = self.user_repository.update_profile(user, full_name=request.full_name, email=request.email)
        self.user_repository.db.commit()
        return self._build_user_response(updated)

    def change_password(self, user: User, request: ChangePasswordRequest) -> None:
        if not verify_password(request.current_password, user.password_hash):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
        validate_password_strength(request.new_password)
        if request.new_password != request.confirm_password:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Passwords do not match")
        self.user_repository.update_password(user, hash_password(request.new_password))
        self.refresh_token_repository.revoke_user_tokens(user.id)
        self.user_repository.db.commit()