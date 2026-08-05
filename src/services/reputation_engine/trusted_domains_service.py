"""
PhishGuard – Trusted Domains Service
======================================
Loads the trusted_domains.json database and provides lookup functions.

This is used as ONE signal among many in the trust score calculation.
It is NEVER the sole determinant of a website's trust score.

The database includes:
  - Known global brands (Google, Microsoft, Apple, etc.)
  - Government domains (.gov, .mil)
  - Educational institutions (.edu, .ac.uk)
  - Major e-commerce sites
  - Banking and financial domains
  - Cloud providers and technology companies
  - Media and news organizations
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Path to trusted domains database
_DEFAULT_DB_PATH = Path(__file__).resolve().parents[3] / "data" / "trusted_domains.json"


class TrustedDomainsService:
    """
    Service for looking up known trusted domains.

    This is used as ONE signal in the reputation engine — it
    contributes a baseline boost but never overrides other signals.
    """

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or _DEFAULT_DB_PATH
        self._domains: Dict[str, Dict[str, Any]] = {}
        self._alias_map: Dict[str, str] = {}
        self._loaded = False

    def _load_db(self) -> None:
        """Load the trusted domains database from JSON file."""
        if self._loaded:
            return

        try:
            if not self.db_path.exists():
                logger.warning("Trusted domains database not found at %s", self.db_path)
                self._loaded = True
                return

            with open(self.db_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            for entry in data.get("domains", []):
                domain = entry.get("domain", "").lower().strip()
                if domain:
                    self._domains[domain] = entry
                    # Map aliases to the primary domain
                    for alias in entry.get("aliases", []):
                        self._alias_map[alias.lower().strip()] = domain
                    # Also map official domains
                    for official in entry.get("official_domains", []):
                        self._alias_map[official.lower().strip()] = domain

            self._loaded = True
            logger.info("Loaded %d trusted domains from database", len(self._domains))

        except Exception as e:
            logger.error("Failed to load trusted domains database: %s", e)
            self._loaded = True

    def lookup(self, domain: str) -> Optional[Dict[str, Any]]:
        """
        Look up a domain in the trusted domains database.

        Args:
            domain: The domain to look up (e.g., "google.com")

        Returns:
            Domain entry dict if found, None otherwise.
            Entry contains: domain, company, industry, baseline_trust, aliases, official_domains
        """
        self._load_db()
        domain_lower = domain.lower().strip()

        # Direct lookup
        if domain_lower in self._domains:
            return self._domains[domain_lower]

        # Alias lookup
        if domain_lower in self._alias_map:
            primary = self._alias_map[domain_lower]
            return self._domains.get(primary)

        # Subdomain lookup: check if any parent domain is trusted
        # e.g., "mail.google.com" should match "google.com"
        parts = domain_lower.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self._domains:
                return self._domains[parent]
            if parent in self._alias_map:
                primary = self._alias_map[parent]
                return self._domains.get(primary)

        return None

    def is_trusted_domain(self, domain: str) -> bool:
        """Check if a domain is in the trusted domains database."""
        return self.lookup(domain) is not None

    def get_baseline_trust(self, domain: str) -> Optional[int]:
        """
        Get the baseline trust score for a domain.

        Returns None if domain is not in the database.
        The baseline trust is used as ONE signal, not the final score.
        """
        entry = self.lookup(domain)
        if entry:
            return entry.get("baseline_trust")
        return None

    def get_company_name(self, domain: str) -> Optional[str]:
        """Get the company name for a trusted domain."""
        entry = self.lookup(domain)
        if entry:
            return entry.get("company")
        return None

    def get_industry(self, domain: str) -> Optional[str]:
        """Get the industry for a trusted domain."""
        entry = self.lookup(domain)
        if entry:
            return entry.get("industry")
        return None

    def is_government_domain(self, domain: str) -> bool:
        """Check if domain is a government entity."""
        entry = self.lookup(domain)
        if entry and entry.get("industry") == "Government":
            return True
        # Also check TLD
        domain_lower = domain.lower().strip()
        if domain_lower.endswith(".gov") or domain_lower.endswith(".mil") or domain_lower.endswith(".govt"):
            return True
        return False

    def is_education_domain(self, domain: str) -> bool:
        """Check if domain is an educational institution."""
        entry = self.lookup(domain)
        if entry and entry.get("industry") == "Education":
            return True
        domain_lower = domain.lower().strip()
        if domain_lower.endswith(".edu") or domain_lower.endswith(".ac.uk") or domain_lower.endswith(".ac.in"):
            return True
        return False

    def get_all_domains(self) -> List[Dict[str, Any]]:
        """Get all trusted domains."""
        self._load_db()
        return list(self._domains.values())

    @property
    def domain_count(self) -> int:
        """Get the count of loaded trusted domains."""
        self._load_db()
        return len(self._domains)
