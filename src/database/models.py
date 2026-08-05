from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.database.database import Base


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('USER', 'ADMIN')", name="ck_users_role"),
        Index("ix_users_email", "email", unique=True),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    full_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="USER")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class Analysis(Base):
    __tablename__ = "analyses"
    __table_args__ = (
        CheckConstraint(
            "status IN ('completed', 'failed')",
            name="ck_analyses_status",
        ),
        Index("ix_analyses_submitted_at", "submitted_at"),
        Index("ix_analyses_final_verdict", "final_verdict"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    final_verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    submitted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="completed",
    )


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    __table_args__ = (
        Index("ix_refresh_tokens_user_id", "user_id"),
        Index("ix_refresh_tokens_expires_at", "expires_at"),
        Index("ix_refresh_tokens_revoked", "revoked"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    refresh_token: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    user: Mapped[User] = relationship(back_populates="refresh_tokens")


class HistoricalScan(Base):
    """Immutable record of every scan performed by the platform."""
    __tablename__ = "historical_scans"
    __table_args__ = (
        Index("ix_historical_scans_domain", "domain"),
        Index("ix_historical_scans_url", "url"),
        Index("ix_historical_scans_timestamp", "scan_timestamp"),
        Index("ix_historical_scans_trust_score", "trust_score"),
        Index("ix_historical_scans_domain_timestamp", "domain", "scan_timestamp"),
        Index("ix_historical_scans_final_verdict", "final_verdict"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    # NOTE: no index=True here — the explicit Index("ix_historical_scans_domain",
    # "domain") in __table_args__ would otherwise be registered twice in the
    # metadata, making create_all() fail on a fresh DB ("index already exists").
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    scan_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    trust_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    final_verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)

    collector_results: Mapped[str | None] = mapped_column(Text, nullable=True, default="{}")
    evidence_graph: Mapped[str | None] = mapped_column(Text, nullable=True, default="{}")
    reasoning_graph: Mapped[str | None] = mapped_column(Text, nullable=True, default="{}")

    contradictions: Mapped[str | None] = mapped_column(Text, nullable=True, default="[]")
    risk_factors: Mapped[str | None] = mapped_column(Text, nullable=True, default="[]")
    positive_signals: Mapped[str | None] = mapped_column(Text, nullable=True, default="[]")
    negative_signals: Mapped[str | None] = mapped_column(Text, nullable=True, default="[]")
    scan_metadata: Mapped[str | None] = mapped_column(Text, nullable=True, default="{}")

    schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    expected_trust: Mapped[float | None] = mapped_column(Float, nullable=True)
    expected_risk: Mapped[float | None] = mapped_column(Float, nullable=True)
    expected_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)

    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)