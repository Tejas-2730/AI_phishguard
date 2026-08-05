"""
PhishGuard – Database Base Configuration
==========================================
Declarative base, shared mixins, and annotated column aliases.

All ORM models import Base, TimestampMixin, SoftDeleteMixin from here.
The centralized import guarantees Alembic's env.py sees every table
when it does `from app.db.base import Base`.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import DateTime, String, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.asyncio import AsyncAttrs
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


# ---------------------------------------------------------------------------
# Declarative base
# ---------------------------------------------------------------------------

class Base(AsyncAttrs, DeclarativeBase):
    """Single declarative base shared by every ORM model in the application."""

    type_annotation_map: dict[Any, Any] = {
        str: String,
        uuid.UUID: UUID(as_uuid=True),
    }

    def to_dict(self) -> dict[str, Any]:
        return {
            col.name: getattr(self, col.name)
            for col in self.__table__.columns  # type: ignore[attr-defined]
        }


# ---------------------------------------------------------------------------
# Mixins
# ---------------------------------------------------------------------------

class TimestampMixin:
    """Adds created_at and updated_at to any model (server-side defaults)."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        comment="Row creation timestamp (UTC)",
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
        comment="Row last-modified timestamp (UTC)",
    )


class SoftDeleteMixin:
    """Adds deleted_at for soft-delete support. NULL = active row."""

    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
        comment="Soft-delete timestamp; NULL means active",
    )

    @property
    def is_deleted(self) -> bool:
        return self.deleted_at is not None

    def soft_delete(self) -> None:
        self.deleted_at = datetime.now(tz=timezone.utc)
