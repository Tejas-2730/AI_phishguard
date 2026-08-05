"""
PhishGuard AI – SOC Repository Layer
======================================
Phase 11: Production persistence layer. All repository classes provide
DB-backed CRUD operations, replacing the previous in-memory dict stores.

Repositories:
  - BaseRepository (abstract base with common CRUD)
  - IOCDatabaseRepository
  - AlertDatabaseRepository
  - CaseDatabaseRepository
  - IncidentDatabaseRepository
  - ReportDatabaseRepository
"""

from src.services.enterprise_soc.repositories.base import BaseRepository
from src.services.enterprise_soc.repositories.ioc_repository import IOCDatabaseRepository
from src.services.enterprise_soc.repositories.alert_repository import AlertDatabaseRepository
from src.services.enterprise_soc.repositories.case_repository import CaseDatabaseRepository
from src.services.enterprise_soc.repositories.incident_repository import IncidentDatabaseRepository
from src.services.enterprise_soc.repositories.report_repository import ReportDatabaseRepository

__all__ = [
    "BaseRepository",
    "IOCDatabaseRepository",
    "AlertDatabaseRepository",
    "CaseDatabaseRepository",
    "IncidentDatabaseRepository",
    "ReportDatabaseRepository",
]
