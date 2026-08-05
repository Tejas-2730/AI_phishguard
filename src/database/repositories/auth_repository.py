from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.database.models import RefreshToken, User


class UserRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_email(self, email: str) -> User | None:
        return self.db.scalar(select(User).where(User.email == email.lower()))

    def get_by_id(self, user_id: str) -> User | None:
        return self.db.scalar(select(User).where(User.id == user_id))

    def create(
        self,
        *,
        full_name: str | None,
        email: str,
        password_hash: str,
        role: str = "USER",
        is_active: bool = True,
        is_verified: bool = True,
    ) -> User:
        user = User(
            full_name=full_name,
            email=email.lower(),
            password_hash=password_hash,
            role=role,
            is_active=is_active,
            is_verified=is_verified,
        )
        self.db.add(user)
        self.db.flush()
        self.db.refresh(user)
        return user

    def update_profile(
        self,
        user: User,
        *,
        full_name: str | None = None,
        email: str | None = None,
    ) -> User:
        if full_name is not None:
            user.full_name = full_name
        if email is not None:
            user.email = email.lower()
        self.db.flush()
        self.db.refresh(user)
        return user

    def update_password(self, user: User, password_hash: str) -> User:
        user.password_hash = password_hash
        self.db.flush()
        self.db.refresh(user)
        return user


class RefreshTokenRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(
        self,
        *,
        user_id: str,
        refresh_token: str,
        expires_at: datetime,
    ) -> RefreshToken:
        token = RefreshToken(
            user_id=user_id,
            refresh_token=refresh_token,
            expires_at=expires_at,
            revoked=False,
        )
        self.db.add(token)
        self.db.flush()
        self.db.refresh(token)
        return token

    def get_active(self, refresh_token: str) -> RefreshToken | None:
        return self.db.scalar(
            select(RefreshToken).where(
                RefreshToken.refresh_token == refresh_token,
                RefreshToken.revoked.is_(False),
            )
        )

    def revoke(self, refresh_token: str) -> RefreshToken | None:
        token = self.db.scalar(
            select(RefreshToken).where(RefreshToken.refresh_token == refresh_token)
        )
        if token:
            token.revoked = True
            self.db.flush()
            self.db.refresh(token)
        return token

    def revoke_user_tokens(self, user_id: str) -> None:
        tokens = self.db.scalars(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked.is_(False),
            )
        ).all()
        for token in tokens:
            token.revoked = True
        self.db.flush()