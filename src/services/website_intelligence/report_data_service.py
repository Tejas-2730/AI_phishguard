from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from typing import Any


class ReportDataService:
    def build_section(self, data: Any) -> dict[str, Any]:
        if data is None:
            return {}
        if hasattr(data, "__dataclass_fields__"):
            return asdict(data)
        if isinstance(data, dict):
            return dict(data)
        return {"value": data}

    def build_report(self, sections: dict[str, Any]) -> dict[str, Any]:
        return {key: self.build_section(value) for key, value in sections.items()}

    @staticmethod
    def format_missing(value: Any, fallback: str = "Unavailable") -> Any:
        if value in (None, "", [], {}):
            return fallback
        return value

    @staticmethod
    def format_datetime(value: datetime | None) -> datetime | None:
        return value
