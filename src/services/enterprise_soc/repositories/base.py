"""
PhishGuard AI – Base Repository
=================================
Abstract base class for all SOC database repositories.
Provides common CRUD operations, pagination, and filtering.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Generic, List, Optional, Tuple, Type, TypeVar

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.database.database import Base, SessionLocal

logger = logging.getLogger(__name__)

ModelT = TypeVar("ModelT", bound=Base)


class BaseRepository(Generic[ModelT]):
    """Abstract base repository with common database operations."""

    def __init__(self, model_class: Type[ModelT], db: Optional[Session] = None) -> None:
        self.model_class = model_class
        self._db = db

    @property
    def db(self) -> Session:
        if self._db is None:
            self._db = SessionLocal()
        return self._db

    def get(self, id: str) -> Optional[ModelT]:
        """Get a single record by ID."""
        return self.db.get(self.model_class, id)

    def get_all(self) -> List[ModelT]:
        """Get all records."""
        stmt = select(self.model_class)
        return list(self.db.execute(stmt).scalars().all())

    def count(self) -> int:
        """Get total record count."""
        stmt = select(func.count(self.model_class.id))
        return self.db.execute(stmt).scalar() or 0

    def create(self, **kwargs) -> ModelT:
        """Create a new record."""
        instance = self.model_class(**kwargs)
        self.db.add(instance)
        self.db.commit()
        self.db.refresh(instance)
        return instance

    def update(self, id: str, **kwargs) -> Optional[ModelT]:
        """Update a record by ID. Returns None if not found."""
        instance = self.get(id)
        if not instance:
            return None
        for key, value in kwargs.items():
            if hasattr(instance, key) and value is not None:
                setattr(instance, key, value)
        self.db.commit()
        self.db.refresh(instance)
        return instance

    def delete(self, id: str) -> bool:
        """Delete a record by ID. Returns True if deleted."""
        instance = self.get(id)
        if not instance:
            return False
        self.db.delete(instance)
        self.db.commit()
        return True

    def paginate(
        self,
        page: int = 1,
        page_size: int = 50,
        order_by: str = "created_at",
        descending: bool = True,
        filters: Optional[Dict[str, Any]] = None,
    ) -> Tuple[List[ModelT], int]:
        """Paginate records with optional filters."""
        stmt = select(self.model_class)

        if filters:
            for key, value in filters.items():
                if hasattr(self.model_class, key) and value is not None:
                    column = getattr(self.model_class, key)
                    if isinstance(value, str):
                        stmt = stmt.where(column.ilike(f"%{value}%"))
                    else:
                        stmt = stmt.where(column == value)

        # Ordering
        order_col = getattr(self.model_class, order_by, None)
        if order_col is not None:
            stmt = stmt.order_by(order_col.desc() if descending else order_col.asc())

        # Count total
        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = self.db.execute(count_stmt).scalar() or 0

        # Paginate
        offset = (page - 1) * page_size
        stmt = stmt.offset(offset).limit(page_size)
        results = list(self.db.execute(stmt).scalars().all())

        return results, total

    def close(self) -> None:
        """Close the database session."""
        if self._db is not None:
            self._db.close()
            self._db = None

    # ── JSON field helpers ──────────────────────────────────────────

    @staticmethod
    def json_encode(data: Any) -> str:
        """Encode data to JSON string for storage in Text columns."""
        return json.dumps(data, default=str)

    @staticmethod
    def json_decode(data: str, default: Any = None) -> Any:
        """Decode JSON string back to Python objects."""
        if not data:
            return default or []
        try:
            return json.loads(data)
        except (json.JSONDecodeError, TypeError):
            return default or []
