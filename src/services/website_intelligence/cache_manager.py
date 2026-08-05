"""
[DEPRECATED] Legacy SQLite-based cache manager.

Use IntelligenceCacheManager from src.services.intelligence_v2.cache_manager instead.
This file is kept for backward compatibility during migration.
"""

import warnings
import os
import json
import logging
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

warnings.warn(
    "CacheManager (website_intelligence) is deprecated. Use IntelligenceCacheManager from "
    "src.services.intelligence_v2.cache_manager instead.",
    DeprecationWarning,
    stacklevel=2,
)

logger = logging.getLogger(__name__)


class CacheManager:
    """[DEPRECATED] Legacy SQLite-based cache.

    Use IntelligenceCacheManager from src.services.intelligence_v2.cache_manager instead.
    """

    _instance = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(CacheManager, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self, cache_dir: Optional[str] = None):
        if self._initialized:
            return

        self.lock = threading.Lock()
        if cache_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
            self.cache_dir = os.path.join(base_dir, "backend", "intel_cache")
        else:
            self.cache_dir = cache_dir

        os.makedirs(self.cache_dir, exist_ok=True)
        self.db_path = os.path.join(self.cache_dir, "lookup_cache.db")

        # Initialize DB
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            try:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS lookup_cache (cache_key TEXT PRIMARY KEY, expires_at TEXT, value TEXT)"
                )
                conn.commit()
            except Exception as e:
                logger.error("Failed to initialize lookup cache DB: %s", e)
            finally:
                conn.close()

        self._initialized = True

    def get(self, namespace: str, key: str) -> Optional[Any]:
        if not key:
            return None

        cache_key = f"{namespace}:{key}"
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            try:
                cursor = conn.cursor()
                cursor.execute("SELECT expires_at, value FROM lookup_cache WHERE cache_key = ?", (cache_key,))
                row = cursor.fetchone()
                if not row:
                    return None

                expires_at_str, value_str = row
                if expires_at_str:
                    try:
                        expires_at = datetime.fromisoformat(expires_at_str)
                        if expires_at.tzinfo is None:
                            expires_at = expires_at.replace(tzinfo=timezone.utc)

                        if datetime.now(timezone.utc) > expires_at:
                            # Expired, delete from SQLite
                            cursor.execute("DELETE FROM lookup_cache WHERE cache_key = ?", (cache_key,))
                            conn.commit()
                            return None
                    except Exception as e:
                        logger.warning("Error parsing cache expiration time: %s", e)
                        return None

                return json.loads(value_str) if value_str else None
            except Exception as e:
                logger.warning("Cache fetch error for %s: %s", cache_key, e)
                return None
            finally:
                conn.close()

    def set(self, namespace: str, key: str, value: Any, ttl_hours: float = 24.0):
        if not key or value is None:
            return

        cache_key = f"{namespace}:{key}"
        expires_at = datetime.now(timezone.utc) + timedelta(hours=ttl_hours)

        try:
            value_str = json.dumps(value, default=str)
        except Exception as e:
            logger.warning("Failed to serialize cache value for %s: %s", cache_key, e)
            return

        with self.lock:
            conn = sqlite3.connect(self.db_path)
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO lookup_cache (cache_key, expires_at, value) VALUES (?, ?, ?)",
                    (cache_key, expires_at.isoformat(), value_str)
                )
                conn.commit()
            except Exception as e:
                logger.warning("Cache write error for %s: %s", cache_key, e)
            finally:
                conn.close()
