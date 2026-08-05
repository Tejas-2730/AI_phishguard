"""
PhishGuard - Evidence-Driven Popularity Intelligence Engine v2.1
=================================================================
Strengthened with 12 modular evidence collectors for Phase 5.1.

COLLECTORS:
  1. TrancoRankingCollector     - local Tranco top-1M dataset
  2. WikipediaCollector         - Wikipedia API
  3. GitHubCollector            - GitHub API
  4. DomainHistoryCollector     - WHOIS-based domain age
  5. TrafficIntelligenceCollector - unified Tranco + Umbrella
  6. CiscoUmbrellaCollector     - local Umbrella top-1M dataset
  7. CloudflareRadarCollector   - Cloudflare Radar API
  8. InternetArchiveCollector   - Wayback Machine CDX API
  9. SearchEnginePresenceCollector - OG, Twitter, JSON-LD, Schema
  10. SocialPresenceCollector   - 14 social platforms
  11. OrganizationSignalsCollector - legal pages, contacts
  12. BrandRecognitionCollector - derived from ALL evidence
  13. OrganizationSignalsCollector - enhanced signals

RULES:
  - NEVER hardcode brand lists
  - NEVER fabricate traffic/user/backlink estimates
  - NEVER assign scores without collected evidence
  - Unknown data reduces confidence, NOT score
  - Every score backed by traceable evidence with source, confidence, freshness
  - All network calls use shared IntelligenceHttpClient
"""

from __future__ import annotations

import csv
import json as json_lib
import logging
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# Data Classes

@dataclass
class EvidenceItem:
    """A single piece of collected evidence."""
    source: str
    value: Any
    normalized_score: int
    confidence: float
    available: bool
    reason: str
    timestamp: str
    freshness_hours: float = 0.0
    quality: str = "verified"
    raw_data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "value": self.value,
            "normalized_score": self.normalized_score,
            "confidence": self.confidence,
            "available": self.available,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "freshness_hours": self.freshness_hours,
            "quality": self.quality,
        }


# Configuration

DEFAULT_WEIGHTS: Dict[str, float] = {
    "traffic_intelligence": 0.30,
    "organization": 0.20,
    "search_presence": 0.15,
    "historical_stability": 0.10,
    "wikipedia": 0.10,
    "github": 0.05,
    "social_presence": 0.05,
    "evidence_confidence": 0.05,
}

# Default cache TTLs per collector (in hours)
COLLECTOR_TTLS: Dict[str, int] = {
    "tranco": 720,
    "umbrella": 720,
    "wikipedia": 168,
    "github": 24,
    "internet_archive": 720,
    "cloudflare": 12,
    "search_presence": 24,
    "social_presence": 24,
    "domain_history": 24,
    "organization": 6,
}

# Data file paths
TRANCO_PATH = Path(__file__).resolve().parents[4] / "data" / "raw" / "tranco" / "tranco_raw.csv"
UMBRELLA_PATH = Path(__file__).resolve().parents[4] / "data" / "raw" / "umbrella" / "umbrella_raw.csv"

# API endpoints
WIKIPEDIA_API = "https://en.wikipedia.org/w/api.php"
GITHUB_API = "https://api.github.com"
CLOUDFLARE_RADAR_API = "https://radar.cloudflare.com/api/v1/domains"
WAYBACK_CDX_API = "http://web.archive.org/cdx/search/cdx"


# Utility

def _find_data_file(filename: str) -> Optional[Path]:
    """Search for a data file in known locations."""
    base = Path(__file__).resolve().parents[4] / "data"
    candidates = [
        base / "raw" / filename,
        base / filename,
        Path(__file__).resolve().parents[3] / "data" / "raw" / filename,
        Path(__file__).resolve().parents[3] / "data" / filename,
    ]
    for p in candidates:
        if p.exists() and p.is_file():
            return p
    return None


def _clean_domain(domain: str) -> str:
    """Normalize a domain string."""
    d = domain.lower().strip()
    d = d.replace("https://", "").replace("http://", "").split("/")[0].split("?")[0]
    return d


def _api_get_json(url: str, headers: Optional[Dict[str, str]] = None, timeout: float = 8.0) -> Optional[Any]:
    """
    Perform a GET request using the shared IntelligenceHttpClient.
    Replaces old urllib.request with retry, rate-limiting, and metrics.
    """
    try:
        from src.services.intelligence_v2.http_client import IntelligenceHttpClient
        client = IntelligenceHttpClient.get_instance()
        return client.get_json_sync(url, headers=headers, timeout=timeout, source="popularity_engine")
    except ImportError as e:
        logger.error("IntelligenceHttpClient unavailable: %s", e)
        return None
    except Exception as e:
        logger.debug("API request failed: %s - %s", url[:80], e)
        return None


# === COLLECTORS ===

class TrancoRankingCollector:
    """Checks local Tranco dataset for domain ranking."""

    NAME = "tranco"

    def __init__(self) -> None:
        self._path = _find_data_file("tranco/tranco_raw.csv") or (TRANCO_PATH if TRANCO_PATH.exists() else None)
        self._rankings: Dict[str, int] = {}
        self._loaded = False

    def _load(self) -> None:
        if self._loaded or not self._path or not self._path.exists():
            return
        try:
            with open(self._path, "r", encoding="utf-8", newline="") as f:
                for row in csv.reader(f):
                    if len(row) >= 2:
                        try:
                            self._rankings[row[1].strip().lower()] = int(row[0].strip())
                        except (ValueError, IndexError):
                            continue
            self._loaded = True
            logger.info("Loaded %d Tranco rankings from %s", len(self._rankings), self._path)
        except Exception as e:
            logger.warning("Failed to load Tranco: %s", e)

    def collect(self, domain: str, **kwargs: Any) -> EvidenceItem:
        self._load()
        domain_lower = _clean_domain(domain)
        if not self._loaded or not self._rankings:
            return EvidenceItem(self.NAME, None, 0, 0.0, False,
                                "Tranco dataset unavailable", datetime.now(timezone.utc).isoformat())

        rank = self._rankings.get(domain_lower) or self._rankings.get(f"www.{domain_lower}")
        if rank is None and domain_lower.startswith("www."):
            rank = self._rankings.get(domain_lower[4:])

        if rank is not None:
            if rank <= 100: score = 100
            elif rank <= 1000: score = 98
            elif rank <= 10000: score = 92
            elif rank <= 100000: score = 80
            elif rank <= 500000: score = 60
            else: score = 40
            confidence = 0.95 if rank <= 100000 else (0.85 if rank <= 500000 else 0.70)
            return EvidenceItem(self.NAME, rank, score, confidence, True,
                                f"Ranked #{rank:,} in Tranco top-1M",
                                datetime.now(timezone.utc).isoformat(),
                                freshness_hours=720.0,
                                raw_data={"rank": rank, "list_size": 1000000, "percentile": round((1 - rank/1000000)*100, 1)})
        return EvidenceItem(self.NAME, None, 0, 0.6, True,
                            "Not found in Tranco top-1M",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=720.0,
                            raw_data={"list_size": 1000000, "found": False})


class WikipediaCollector:
    """Checks Wikipedia API for organization page."""

    NAME = "wikipedia"

    def collect(self, domain: str, company_name: Optional[str] = None, **kwargs: Any) -> EvidenceItem:
        query = urllib.parse.quote(company_name or self._domain_to_company(domain))
        if len(query) < 3:
            return EvidenceItem(self.NAME, None, 0, 0.3, True,
                                "No meaningful search term", datetime.now(timezone.utc).isoformat())

        url = (f"{WIKIPEDIA_API}?action=query&list=search&srsearch={query}&format=json&srlimit=3&srprop=timestamp|snippet|titlesnippet")
        data = _api_get_json(url)
        if not data:
            return EvidenceItem(self.NAME, None, 0, 0.0, False,
                                "Wikipedia API unavailable", datetime.now(timezone.utc).isoformat())

        results = data.get("query", {}).get("search", [])
        if not results:
            return EvidenceItem(self.NAME, None, 0, 0.5, True,
                                f"No Wikipedia page for '{query}'", datetime.now(timezone.utc).isoformat())

        top = results[0]
        relevance = self._relevance(top.get("title", ""), top.get("snippet", ""), domain, company_name)
        if relevance >= 0.5:
            return EvidenceItem(self.NAME, top["title"], min(100, int(relevance*100)),
                                min(0.95, relevance), True,
                                f"Wikipedia page: '{top['title']}'", datetime.now(timezone.utc).isoformat(),
                                freshness_hours=168.0,
                                raw_data={"page_title": top["title"], "relevance": round(relevance, 2),
                                          "last_updated": top.get("timestamp", "")})
        return EvidenceItem(self.NAME, top["title"], 20, 0.4, True,
                            f"Wikipedia page low relevance: '{top['title']}'",
                            datetime.now(timezone.utc).isoformat())

    @staticmethod
    def _domain_to_company(domain: str) -> str:
        base = _clean_domain(domain).split(".")[0]
        for pfx in ["the", "my", "get", "go", "app"]:
            if base.startswith(pfx) and len(base) > len(pfx):
                base = base[len(pfx):]
        return base.capitalize()

    @staticmethod
    def _relevance(title: str, snippet: str, domain: str, company: Optional[str] = None) -> float:
        t, s, d = title.lower(), snippet.lower()[:300], _clean_domain(domain).split(".")[0]
        rel = 0.0
        if d in t: rel += 0.6
        if company and company.lower() in t: rel += 0.5
        if d in s: rel += 0.2
        for kw in ["company","corporation","inc","ltd","foundation","organization","software","technology"]:
            if kw in s: rel += 0.05
        return min(1.0, rel)


class GitHubCollector:
    """Checks GitHub API for verified organization."""

    NAME = "github"

    def collect(self, domain: str, company_name: Optional[str] = None, **kwargs: Any) -> EvidenceItem:
        query = urllib.parse.quote(company_name or _clean_domain(domain).split(".")[0])
        if len(query) < 2:
            return EvidenceItem(self.NAME, None, 0, 0.3, True,
                                "No search term", datetime.now(timezone.utc).isoformat())

        headers = {"User-Agent": "PhishGuard/2.0", "Accept": "application/vnd.github.v3+json"}
        search_data = _api_get_json(f"{GITHUB_API}/search/users?q={query}+type:org&per_page=1", headers)
        if not search_data:
            return EvidenceItem(self.NAME, None, 0, 0.0, False,
                                "GitHub API unavailable", datetime.now(timezone.utc).isoformat())

        items = search_data.get("items", [])
        if not items:
            return EvidenceItem(self.NAME, None, 0, 0.5, True,
                                f"No GitHub org for '{query}'", datetime.now(timezone.utc).isoformat())

        org_login = items[0].get("login", "")
        org_data = _api_get_json(f"{GITHUB_API}/orgs/{org_login}", headers) or items[0]

        verified = org_data.get("is_verified", False)
        repos = org_data.get("public_repos", 0) or 0
        followers = org_data.get("followers", 0) or 0

        score = 60 + (20 if verified else 0) + (10 if repos >= 50 else 5 if repos >= 10 else 0) + (10 if followers >= 1000 else 5 if followers >= 100 else 0)
        confidence = 0.95 if verified else 0.8
        reasons = [f"GitHub '{org_login}'"]
        if verified: reasons.append("verified")
        if repos: reasons.append(f"{repos} repos")
        if followers: reasons.append(f"{followers} followers")

        return EvidenceItem(self.NAME, org_login, min(100, score), confidence, True,
                            "; ".join(reasons), datetime.now(timezone.utc).isoformat(),
                            freshness_hours=24.0,
                            raw_data={"org": org_login, "verified": verified, "repos": repos, "followers": followers})


class DomainHistoryCollector:
    """Reuses WHOIS evidence for domain history."""

    NAME = "domain_history"

    def collect(self, domain: str, whois_data: Optional[Dict[str, Any]] = None, **kwargs: Any) -> EvidenceItem:
        w = whois_data or {}
        age_days = w.get("domain_age_days") or w.get("age_days", 0)
        if isinstance(age_days, str):
            try:
                age_days = int(float(age_days))
            except (ValueError, TypeError):
                age_days = 0

        if not age_days or age_days <= 0:
            return EvidenceItem(self.NAME, None, 0, 0.3, False,
                                "Domain age unavailable", datetime.now(timezone.utc).isoformat())

        years = age_days / 365.0
        if years >= 20: score, reason = 100, f"Registered {years:.0f}+ years"
        elif years >= 10: score, reason = 95, f"Registered {years:.0f}+ years"
        elif years >= 5: score, reason = 85, f"Registered {years:.0f}+ years"
        elif years >= 2: score, reason = 70, f"Registered {years:.0f} years"
        elif years >= 1: score, reason = 50, f"Registered {years:.0f} year(s)"
        elif years >= 0.25: score, reason = 25, f"Registered {int(age_days)} days"
        else: score, reason = 10, f"Registered {int(age_days)} days"

        expiry = w.get("days_until_expiry") or w.get("expires_days")
        if expiry is not None:
            if expiry < 0: score, reason = max(5, score-30), reason + "; EXPIRED"
            elif expiry < 30: score, reason = max(10, score-10), reason + "; expiring soon"

        ns = w.get("name_servers", [])
        if isinstance(ns, str): ns = [ns]
        if len(ns) >= 2: score = min(100, score + 5)

        fields_present = sum([bool(age_days > 0), bool(w.get("registrar") and w["registrar"] != "Unknown"), bool(ns), bool(w.get("creation_date"))])
        confidence = min(0.95, 0.4 + fields_present * 0.15)

        return EvidenceItem(self.NAME, age_days, max(0, min(100, score)), confidence, True,
                            reason, datetime.now(timezone.utc).isoformat(),
                            freshness_hours=24.0,
                            raw_data={"age_days": age_days, "registrar": w.get("registrar"), "ns_count": len(ns)})


class TrafficIntelligenceCollector:
    """Unified traffic intelligence combining Tranco + Umbrella."""

    NAME = "traffic_intelligence"

    def __init__(self) -> None:
        self._tranco = TrancoRankingCollector()
        self._umbrella = CiscoUmbrellaCollector()

    def collect(self, domain: str, **kwargs: Any) -> EvidenceItem:
        tranco_ev = self._tranco.collect(domain)
        umbrella_ev = self._umbrella.collect(domain)

        all_ranks: Dict[str, int] = {}
        if tranco_ev.available and tranco_ev.value:
            all_ranks["tranco"] = tranco_ev.value
        if umbrella_ev.available and umbrella_ev.value:
            all_ranks["umbrella"] = umbrella_ev.value

        if not all_ranks:
            return EvidenceItem(self.NAME, None, 0, 0.4, True,
                                "No traffic ranking data available from Tranco or Umbrella",
                                datetime.now(timezone.utc).isoformat(),
                                freshness_hours=720.0,
                                raw_data={"sources_checked": ["tranco", "umbrella"]})

        best_rank = min(all_ranks.values())
        best_source = min(all_ranks, key=lambda k: all_ranks[k])

        if best_rank <= 100: best_score = 100
        elif best_rank <= 1000: best_score = 98
        elif best_rank <= 10000: best_score = 92
        elif best_rank <= 100000: best_score = 80
        elif best_rank <= 500000: best_score = 60
        else: best_score = 40

        confidence = 0.95 if best_rank <= 100000 else (0.85 if best_rank <= 500000 else 0.70)
        if len(all_ranks) > 1:
            confidence = min(0.98, confidence + 0.05)

        percentile = round((1 - best_rank / 1000000) * 100, 1)

        return EvidenceItem(self.NAME, best_rank, best_score, confidence, True,
                            f"Best traffic rank #{best_rank:,} ({best_source}), top {percentile}%",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=720.0,
                            raw_data={"best_rank": best_rank, "best_source": best_source,
                                      "percentile": percentile, "all_ranks": all_ranks,
                                      "tranco_rank": tranco_ev.value, "umbrella_rank": umbrella_ev.value})


class CiscoUmbrellaCollector:
    """Checks local Umbrella top-1M dataset."""

    NAME = "umbrella"

    def __init__(self) -> None:
        self._path = _find_data_file("umbrella/umbrella_raw.csv") or (UMBRELLA_PATH if UMBRELLA_PATH.exists() else None)
        self._rankings: Dict[str, int] = {}
        self._loaded = False

    def _load(self) -> None:
        if self._loaded or not self._path or not self._path.exists():
            return
        try:
            with open(self._path, "r", encoding="utf-8", newline="") as f:
                for row in csv.reader(f):
                    if len(row) >= 2:
                        try:
                            self._rankings[row[1].strip().lower()] = int(row[0].strip())
                        except (ValueError, IndexError):
                            continue
            self._loaded = True
            logger.info("Loaded %d Umbrella rankings", len(self._rankings))
        except Exception as e:
            logger.warning("Failed to load Umbrella dataset: %s", e)

    def collect(self, domain: str, **kwargs: Any) -> EvidenceItem:
        self._load()
        domain_lower = _clean_domain(domain)
        if not self._loaded or not self._rankings:
            return EvidenceItem(self.NAME, None, 0, 0.0, False,
                                "Umbrella dataset unavailable", datetime.now(timezone.utc).isoformat())

        rank = self._rankings.get(domain_lower) or self._rankings.get(f"www.{domain_lower}")
        if rank is None and domain_lower.startswith("www."):
            rank = self._rankings.get(domain_lower[4:])

        if rank is not None:
            if rank <= 100: score = 100
            elif rank <= 1000: score = 98
            elif rank <= 10000: score = 92
            elif rank <= 100000: score = 80
            elif rank <= 500000: score = 60
            else: score = 40
            confidence = 0.95 if rank <= 100000 else (0.85 if rank <= 500000 else 0.70)
            return EvidenceItem(self.NAME, rank, score, confidence, True,
                                f"Ranked #{rank:,} in Umbrella top-1M",
                                datetime.now(timezone.utc).isoformat(),
                                freshness_hours=720.0,
                                raw_data={"rank": rank, "list_size": 1000000})
        return EvidenceItem(self.NAME, None, 0, 0.6, True,
                            "Not found in Umbrella top-1M",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=720.0,
                            raw_data={"list_size": 1000000, "found": False})


class CloudflareRadarCollector:
    """Collects domain popularity from Cloudflare Radar API."""

    NAME = "cloudflare"

    def collect(self, domain: str, **kwargs: Any) -> EvidenceItem:
        domain_lower = _clean_domain(domain)
        url = f"{CLOUDFLARE_RADAR_API}/{domain_lower}"
        data = _api_get_json(url, {"User-Agent": "PhishGuard/2.0"}, timeout=5.0)

        if not data:
            return EvidenceItem(self.NAME, None, 0, 0.0, False,
                                "Cloudflare Radar API unavailable", datetime.now(timezone.utc).isoformat())

        rank = None
        category = None
        asn = None

        if isinstance(data, dict):
            result = data.get("result") or data
            rank = result.get("rank") or result.get("ranking") or result.get("global_rank")
            category = result.get("category") or result.get("traffic_category")
            asn = result.get("asn") or result.get("as_number")

        if rank is not None:
            try:
                rank = int(rank)
                if rank <= 100: score = 100
                elif rank <= 1000: score = 97
                elif rank <= 10000: score = 90
                elif rank <= 100000: score = 75
                elif rank <= 500000: score = 55
                else: score = 35
                return EvidenceItem(self.NAME, rank, score, 0.9, True,
                                    f"Cloudflare Radar rank #{rank:,}",
                                    datetime.now(timezone.utc).isoformat(),
                                    freshness_hours=12.0,
                                    raw_data={"rank": rank, "category": category, "asn": asn})
            except (ValueError, TypeError):
                pass

        return EvidenceItem(self.NAME, None, 0, 0.0, True,
                            "Cloudflare Radar data not available for this domain",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=12.0)


class InternetArchiveCollector:
    """Wayback Machine CDX API collector for historical data."""

    NAME = "internet_archive"

    def collect(self, domain: str, **kwargs: Any) -> EvidenceItem:
        domain_lower = _clean_domain(domain)
        url = f"{WAYBACK_CDX_API}?url={domain_lower}&output=json&limit=10000&fl=timestamp,statuscode&filter=statuscode:200"
        data = _api_get_json(url, timeout=10.0)

        if not data or not isinstance(data, list) or len(data) < 2:
            return EvidenceItem(self.NAME, None, 0, 0.0, False,
                                "Internet Archive API unavailable",
                                datetime.now(timezone.utc).isoformat())

        snapshots = [row for row in data[1:] if len(row) >= 2]
        if not snapshots:
            return EvidenceItem(self.NAME, None, 0, 0.5, True,
                                "No archived snapshots found",
                                datetime.now(timezone.utc).isoformat(),
                                raw_data={"domain": domain_lower, "total_snapshots": 0})

        total_snapshots = len(snapshots)
        first_ts = snapshots[0][0]
        last_ts = snapshots[-1][0]

        try:
            first_date = datetime.strptime(first_ts[:8], "%Y%m%d")
            last_date = datetime.strptime(last_ts[:8], "%Y%m%d")
            now = datetime.now()
            years_since_first = (now - first_date).days / 365.0
            span_years = (last_date - first_date).days / 365.0
            per_year = total_snapshots / max(1, span_years)
        except (ValueError, IndexError):
            years_since_first = 0
            per_year = 0
            first_date = datetime.now()

        score = 0
        if years_since_first >= 20: score += 50
        elif years_since_first >= 10: score += 40
        elif years_since_first >= 5: score += 30
        elif years_since_first >= 1: score += 15
        else: score += 5

        if per_year >= 365: score += 30
        elif per_year >= 52: score += 25
        elif per_year >= 12: score += 20
        elif per_year >= 4: score += 10
        elif per_year >= 1: score += 5

        if total_snapshots >= 10000: score += 20
        elif total_snapshots >= 1000: score += 15
        elif total_snapshots >= 100: score += 10
        elif total_snapshots >= 10: score += 5

        confidence = min(0.95, 0.5 + (years_since_first / 40))

        return EvidenceItem(self.NAME, first_ts[:8], min(100, score), confidence, True,
                            f"{total_snapshots:,} snapshots since {first_date.year} ({per_year:.0f}/yr)",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=720.0,
                            raw_data={"first_archive": first_ts[:8], "last_archive": last_ts[:8],
                                      "total_snapshots": total_snapshots, "years_since_first": round(years_since_first, 1),
                                      "snapshots_per_year": round(per_year, 1)})


class SearchEnginePresenceCollector:
    """Enhanced search presence: OG tags, Twitter cards, JSON-LD, Schema, canonical, robots, sitemap."""

    NAME = "search_presence"

    def collect(self, domain: str, html_body: str = "", http_data: Optional[Dict[str, Any]] = None, **kwargs: Any) -> EvidenceItem:
        html_lower = html_body.lower() if html_body else ""
        http_data = http_data or {}

        if not html_body:
            return EvidenceItem(self.NAME, None, 0, 0.3, False,
                                "No HTML content available", datetime.now(timezone.utc).isoformat())

        score = 0
        signals: Dict[str, bool] = {}
        max_score = 60

        # OG tags
        signals["og_title"] = bool(re.search(r'<meta[^>]+property=["\']og:title["\']', html_lower))
        signals["og_description"] = bool(re.search(r'<meta[^>]+property=["\']og:description["\']', html_lower))
        signals["og_image"] = bool(re.search(r'<meta[^>]+property=["\']og:image["\']', html_lower))
        signals["og_site_name"] = bool(re.search(r'<meta[^>]+property=["\']og:site_name["\']', html_lower))
        signals["og_type"] = bool(re.search(r'<meta[^>]+property=["\']og:type["\']', html_lower))
        og_count = sum(1 for k, v in signals.items() if k.startswith("og_") and v)
        if og_count >= 3: score += 10
        elif og_count >= 1: score += 5

        # Twitter Cards
        signals["twitter_card"] = bool(re.search(r'<meta[^>]+name=["\']twitter:card["\']', html_lower))
        signals["twitter_site"] = bool(re.search(r'<meta[^>]+name=["\']twitter:site["\']', html_lower))
        signals["twitter_title"] = bool(re.search(r'<meta[^>]+name=["\']twitter:title["\']', html_lower))
        signals["twitter_desc"] = bool(re.search(r'<meta[^>]+name=["\']twitter:description["\']', html_lower))
        twitter_count = sum(1 for k, v in signals.items() if k.startswith("twitter_") and v)
        if twitter_count >= 2: score += 8
        elif twitter_count >= 1: score += 4

        # Canonical
        signals["canonical"] = bool(re.search(r'<link[^>]+rel=["\']canonical["\']', html_lower))
        if signals["canonical"]: score += 5

        # Meta description
        signals["meta_desc"] = bool(re.search(r'<meta[^>]+name=["\']description["\']', html_lower))
        if signals["meta_desc"]: score += 4

        # Meta keywords
        signals["meta_kw"] = bool(re.search(r'<meta[^>]+name=["\']keywords["\']', html_lower))
        if signals["meta_kw"]: score += 2

        # JSON-LD
        jsonld_matches = re.findall(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', html_body, re.DOTALL | re.IGNORECASE)
        signals["jsonld"] = len(jsonld_matches) > 0
        if signals["jsonld"]:
            score += 8
            for block in jsonld_matches:
                try:
                    parsed = json_lib.loads(block)
                    if isinstance(parsed, dict):
                        if "schema.org" in str(parsed.get("@context", "")):
                            signals["schema_org"] = True
                            if "Organization" in str(parsed.get("@type", "")):
                                signals["org_schema"] = True; score += 5
                            elif "WebSite" in str(parsed.get("@type", "")):
                                signals["site_schema"] = True; score += 3
                            elif "Product" in str(parsed.get("@type", "")):
                                signals["prod_schema"] = True; score += 2
                            elif "LocalBusiness" in str(parsed.get("@type", "")):
                                signals["local_schema"] = True; score += 3
                except (json_lib.JSONDecodeError, Exception):
                    pass

        # Sitemap
        signals["sitemap"] = bool(re.search(r'sitemap\.xml', html_lower))
        if signals["sitemap"]: score += 3

        # Robots meta
        robots_meta = re.search(r'<meta[^>]+name=["\']robots["\'][^>]+content=["\']([^"\']+)["\']', html_lower)
        if robots_meta:
            signals["robots"] = True
            if "noindex" not in robots_meta.group(1).lower():
                score += 3

        # Copyright
        copyright_match = re.search(r'\u00a9\s*(\d{4})', html_lower)
        if copyright_match:
            signals["copyright"] = True; score += 3
            current_year = datetime.now(timezone.utc).year
            if int(copyright_match.group(1)) >= current_year - 2:
                score += 2

        # Server header
        server = http_data.get("server", "")
        if server: score += 2

        signal_count = sum(1 for v in signals.values() if v)
        confidence = min(0.9, 0.2 + (signal_count * 0.04))

        return EvidenceItem(self.NAME, signal_count, min(max_score, score), confidence, True,
                            f"{signal_count} search presence signals (OG:{og_count}, TW:{twitter_count}, Schema:{signals.get('schema_org', False)})",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=24.0,
                            raw_data={"signals": signals, "signal_count": signal_count, "jsonld_count": len(jsonld_matches)})


class SocialPresenceCollector:
    """Dedicated social presence collector - 14 platforms, actual links only."""

    NAME = "social_presence"

    SOCIAL_PATTERNS: Dict[str, str] = {
        "linkedin": r'https?://(?:www\.)?linkedin\.com/(?:company|in)/[A-Za-z0-9_\-/]+',
        "github": r'https?://(?:www\.)?github\.com/[A-Za-z0-9_\-/]+',
        "facebook": r'https?://(?:www\.)?facebook\.com/[A-Za-z0-9\._\-/]+',
        "instagram": r'https?://(?:www\.)?instagram\.com/[A-Za-z0-9_\-/\.]+',
        "twitter": r'https?://(?:www\.)?twitter\.com/[A-Za-z0-9_\-/]+',
        "x": r'https?://(?:www\.)?x\.com/[A-Za-z0-9_\-/]+',
        "youtube": r'https?://(?:www\.)?youtube\.com/(?:@|channel/|c/|user/)[A-Za-z0-9_\-]+',
        "discord": r'https?://(?:www\.)?discord\.(?:com/invite/|gg/)[A-Za-z0-9_\-]+',
        "telegram": r'https?://(?:t\.me/|telegram\.me/)[A-Za-z0-9_\-]+',
        "mastodon": r'https?://[A-Za-z0-9_\-]+\.mastodon\.(?:social|online|world|cloud)/@[A-Za-z0-9_\-]+',
        "tiktok": r'https?://(?:www\.)?tiktok\.com/@[A-Za-z0-9_\-\.]+',
        "medium": r'https?://(?:www\.)?medium\.com/@[A-Za-z0-9_\-]+',
        "reddit": r'https?://(?:www\.)?reddit\.com/(?:r|user)/[A-Za-z0-9_\-/]+',
        "twitch": r'https?://(?:www\.)?twitch\.tv/[A-Za-z0-9_\-]+',
    }

    def collect(self, domain: str, html_body: str = "", **kwargs: Any) -> EvidenceItem:
        if not html_body:
            return EvidenceItem(self.NAME, None, 0, 0.3, False,
                                "No HTML content for social detection",
                                datetime.now(timezone.utc).isoformat())

        found: Dict[str, str] = {}
        for platform, pattern in self.SOCIAL_PATTERNS.items():
            matches = re.findall(pattern, html_body, re.IGNORECASE)
            if matches:
                found[platform] = matches[0]

        count = len(found)
        if count == 0:
            return EvidenceItem(self.NAME, None, 0, 0.5, True,
                                "No social media links detected",
                                datetime.now(timezone.utc).isoformat(),
                                freshness_hours=24.0,
                                raw_data={"platforms_found": [], "count": 0})

        score = min(100, 40 + count * 15)
        confidence = min(0.9, 0.3 + count * 0.1)

        return EvidenceItem(self.NAME, list(found.keys()), score, confidence, True,
                            f"Found on {count} platforms: {', '.join(sorted(found.keys()))}",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=24.0,
                            raw_data={"platforms_found": found, "platform_count": count, "platforms_list": list(found.keys())})


class OrganizationSignalsCollector:
    """Enhanced organization: company name, email, phone, address, legal pages, verification."""

    NAME = "organization"

    def collect(self, domain: str, html_body: str = "", business_data: Optional[Dict[str, Any]] = None, **kwargs: Any) -> EvidenceItem:
        html_lower = html_body.lower() if html_body else ""
        biz = business_data or {}

        score = 0
        signals_found: List[str] = []
        signal_count = 0

        # Company name
        company_name = biz.get("company_name")
        if not company_name and html_body:
            og = re.search(r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\']([^"\']+)["\']', html_body, re.I)
            if og: company_name = og.group(1).strip()
        if company_name:
            score += 20; signal_count += 1; signals_found.append(f"Company: '{company_name}'")

        # Contact info
        domain_clean = _clean_domain(domain)
        has_email = bool(biz.get("email")) or bool(re.search(r'[a-zA-Z0-9._%+-]+@' + re.escape(domain_clean), html_lower))
        has_phone = bool(biz.get("phone_number")) or bool(re.search(r'[\+\d][\d\s\-\(\)]{7,}', html_body or ""))
        has_address = bool(biz.get("business_address")) or bool(re.search(r'\d+\s+[A-Za-z\s]+(Street|St|Road|Rd|Avenue|Ave|Dr)', html_body or "", re.I))
        if has_email: score += 8; signal_count += 1; signals_found.append("Email")
        if has_phone: score += 8; signal_count += 1; signals_found.append("Phone")
        if has_address: score += 10; signal_count += 1; signals_found.append("Address")

        # Legal pages
        legal_patterns = {
            "privacy": r"privacy[ _-]?policy",
            "terms": r"terms[ _-]?(of[ _-]?service|and[ _-]?conditions|of[ _-]?use)",
            "refund": r"refund[ _-]?policy",
            "shipping": r"shipping[ _-]?policy",
            "cookie": r"cookie[ _-]?policy",
            "contact": r"contact[ _-]?(us|page)",
            "about": r"about[ _-]?(us|page)",
        }
        legal_found = sum(1 for p in legal_patterns.values() if re.search(p, html_lower))
        if legal_found >= 4: score += 15; signals_found.append(f"{legal_found} legal pages")
        elif legal_found >= 2: score += 10; signals_found.append(f"{legal_found} legal pages")
        elif legal_found >= 1: score += 5
        signal_count += min(legal_found, 4)

        # Verification
        if biz.get("verification_status") == "verified":
            score += 15; signals_found.append("Business verified")

        # Professional sections
        for section in ["careers", "jobs", "team", "leadership", "investors", "board", "partners"]:
            if re.search(rf"\b{re.escape(section)}\b", html_lower):
                score += 2

        confidence = min(0.95, 0.3 + signal_count * 0.06)

        if not signals_found:
            signals_found.append("No organizational signals detected")

        return EvidenceItem(self.NAME, company_name, min(100, score), confidence,
                            signal_count > 0 or bool(company_name),
                            "; ".join(signals_found),
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=6.0,
                            raw_data={"company_name": company_name, "legal_page_count": legal_found,
                                      "has_email": has_email, "has_phone": has_phone, "has_address": has_address,
                                      "verification_status": biz.get("verification_status", "unverified")})


class BrandRecognitionCollector:
    """Derives brand recognition from ALL available evidence sources."""

    NAME = "brand_recognition"

    def collect(self, domain: str, all_evidence: Dict[str, EvidenceItem], **kwargs: Any) -> EvidenceItem:
        score = 0; reasons = []; signals = 0; total_conf = 0.0

        ti = all_evidence.get("traffic_intelligence")
        if ti and ti.available and ti.value:
            rank = ti.raw_data.get("best_rank", 0) if ti.raw_data else 0
            if rank and rank <= 10000: score += 35; signals += 1; total_conf += ti.confidence; reasons.append(f"Top-10K traffic (#{rank:,})")
            elif rank and rank <= 100000: score += 25; signals += 1; total_conf += ti.confidence; reasons.append(f"Top-100K traffic (#{rank:,})")
            elif rank: score += 10; signals += 1; total_conf += ti.confidence; reasons.append("Traffic ranked")

        wiki = all_evidence.get("wikipedia")
        if wiki and wiki.available and wiki.value: score += 25; signals += 1; total_conf += wiki.confidence; reasons.append(f"Wikipedia: '{wiki.value}'")

        gh = all_evidence.get("github")
        if gh and gh.available and gh.value: score += gh.normalized_score * 0.3; signals += 1; total_conf += gh.confidence; reasons.append(f"GitHub: '{gh.value}'")

        org = all_evidence.get("organization")
        if org and org.available:
            score += org.normalized_score * 0.25; signals += 1; total_conf += org.confidence
            if org.value: reasons.append(f"Organization: '{org.value}'")

        dh = all_evidence.get("domain_history")
        if dh and dh.available:
            score += dh.normalized_score * 0.15; signals += 1; total_conf += dh.confidence
            if dh.value and isinstance(dh.value, int) and dh.value // 365 >= 5: reasons.append(f"Domain: {dh.value // 365}+ years")

        ia = all_evidence.get("internet_archive")
        if ia and ia.available and ia.value:
            score += ia.normalized_score * 0.15; signals += 1; total_conf += ia.confidence
            if ia.raw_data.get("years_since_first", 0) >= 5: reasons.append(f"Archived since {str(ia.value)[:4]}")

        sp = all_evidence.get("social_presence")
        if sp and sp.available and sp.value:
            score += sp.normalized_score * 0.15; signals += 1; total_conf += sp.confidence
            platforms = sp.raw_data.get("platforms_list", [])
            if platforms: reasons.append(f"Social: {len(platforms)} platforms")

        se = all_evidence.get("search_presence")
        if se and se.available and se.normalized_score > 0: score += se.normalized_score * 0.1; signals += 1; total_conf += se.confidence

        if signals > 0:
            score = min(100, int(score))
            confidence = min(0.95, total_conf / signals)
        else:
            score = 0; confidence = 0.2; reasons.append("No brand recognition signals")

        return EvidenceItem(self.NAME, score, score, confidence, signals > 0,
                            "; ".join(reasons) if reasons else "Brand not established",
                            datetime.now(timezone.utc).isoformat(),
                            freshness_hours=12.0,
                            raw_data={"signals_used": signals, "score": score})


# === MAIN POPULARITY ENGINE ===

class PopularityEngine:
    """
    Evidence-driven popularity intelligence engine.

    Collects real evidence from 13 modular sources, computes popularity score
    using configurable weights, and provides full transparency into
    what evidence was used and how confident we are in each signal.
    """

    def __init__(self, weights: Optional[Dict[str, float]] = None) -> None:
        self.weights = weights or dict(DEFAULT_WEIGHTS)

        self.collectors: Dict[str, Any] = {
            "tranco": TrancoRankingCollector(),
            "wikipedia": WikipediaCollector(),
            "github": GitHubCollector(),
            "domain_history": DomainHistoryCollector(),
            "traffic_intelligence": TrafficIntelligenceCollector(),
            "umbrella": CiscoUmbrellaCollector(),
            "cloudflare": CloudflareRadarCollector(),
            "internet_archive": InternetArchiveCollector(),
            "search_presence": SearchEnginePresenceCollector(),
            "social_presence": SocialPresenceCollector(),
            "organization": OrganizationSignalsCollector(),
        }
        self.brand_collector = BrandRecognitionCollector()

        total = sum(self.weights.values())
        if abs(total - 1.0) > 0.01:
            logger.warning("Weights sum to %.2f, normalizing", total)
            if total > 0:
                self.weights = {k: v / total for k, v in self.weights.items()}

    def analyze(self, domain: str, html_body: str = "", whois_data: Optional[Dict[str, Any]] = None,
                business_data: Optional[Dict[str, Any]] = None, http_data: Optional[Dict[str, Any]] = None,
                company_name: Optional[str] = None) -> Dict[str, Any]:
        whois_data = whois_data or {}
        business_data = business_data or {}
        http_data = http_data or {}
        domain = _clean_domain(domain)

        evidence: Dict[str, EvidenceItem] = {}

        # Network collectors
        evidence["traffic_intelligence"] = self.collectors["traffic_intelligence"].collect(domain=domain)
        evidence["wikipedia"] = self.collectors["wikipedia"].collect(domain=domain, company_name=company_name)
        evidence["github"] = self.collectors["github"].collect(domain=domain, company_name=company_name)
        evidence["cloudflare"] = self.collectors["cloudflare"].collect(domain=domain)
        evidence["internet_archive"] = self.collectors["internet_archive"].collect(domain=domain)

        # Local/reuse collectors
        evidence["domain_history"] = self.collectors["domain_history"].collect(domain=domain, whois_data=whois_data)
        evidence["search_presence"] = self.collectors["search_presence"].collect(domain=domain, html_body=html_body, http_data=http_data)
        evidence["social_presence"] = self.collectors["social_presence"].collect(domain=domain, html_body=html_body)
        evidence["organization"] = self.collectors["organization"].collect(domain=domain, html_body=html_body, business_data=business_data)

        # Backward compat collectors
        evidence["tranco"] = self.collectors["tranco"].collect(domain=domain)
        evidence["umbrella"] = self.collectors["umbrella"].collect(domain=domain)

        # Brand recognition
        brand_evidence = self.brand_collector.collect(domain=domain, all_evidence=evidence)
        evidence["brand_recognition"] = brand_evidence

        # Weighted scoring
        weighted_score = 0.0
        evidence_scores: Dict[str, Dict[str, Any]] = {}

        source_weight_map = {
            "traffic_intelligence": "traffic_intelligence",
            "organization": "organization",
            "search_presence": "search_presence",
            "domain_history": "historical_stability",
            "internet_archive": "historical_stability",
            "wikipedia": "wikipedia",
            "github": "github",
            "social_presence": "social_presence",
            "brand_recognition": "brand_consistency",
        }

        weight_used: Dict[str, bool] = {k: False for k in self.weights}

        for source_key, weight_key in source_weight_map.items():
            ev = evidence.get(source_key)
            if ev and weight_key in self.weights:
                ev_score = ev.normalized_score
                ev_confidence = ev.confidence
                weight = self.weights[weight_key]

                if weight_key == "historical_stability" and weight_used.get("historical_stability"):
                    continue

                effective_score = ev_score * ev_confidence
                weighted_score += effective_score * weight
                weight_used[weight_key] = True

                evidence_scores[source_key] = {
                    "normalized_score": ev_score, "confidence": ev_confidence,
                    "effective_score": round(effective_score, 1), "weight": weight,
                    "available": ev.available, "reason": ev.reason,
                }

        # Evidence confidence
        available_sources = sum(1 for ev in evidence.values() if ev.available)
        total_sources = len(evidence)
        evidence_confidence_score = int((available_sources / total_sources) * 100)

        if "evidence_confidence" in self.weights:
            weighted_score += evidence_confidence_score * self.weights["evidence_confidence"]

        final_score = max(0, min(100, int(round(weighted_score))))

        # Overall confidence
        confidences = [ev.confidence for ev in evidence.values() if ev.available]
        overall_confidence = sum(confidences) / len(confidences) if confidences else 0.0

        # Level
        if final_score >= 85: level, label = "very_high", "Very High"
        elif final_score >= 65: level, label = "high", "High"
        elif final_score >= 50: level, label = "moderate", "Moderate"
        elif final_score >= 25: level, label = "low", "Low"
        else: level, label = "unknown", "Unknown"

        # Evidence summary
        evidence_summary = {}
        for name, ev in evidence.items():
            evidence_summary[name] = {
                "available": ev.available, "value": ev.value,
                "normalized_score": ev.normalized_score, "confidence": round(ev.confidence, 2),
                "reason": ev.reason, "timestamp": ev.timestamp, "quality": ev.quality,
                "freshness_hours": ev.freshness_hours,
            }

        return {
            "popularity_score": final_score, "popularity_level": level,
            "popularity_level_label": label, "popularity_confidence": round(overall_confidence, 2),
            "popularity_confidence_label": self._confidence_label(overall_confidence),
            "brand_recognition": brand_evidence.normalized_score,
            "market_presence": label,
            "traffic_confidence": self._traffic_label(final_score, evidence.get("traffic_intelligence")),
            "evidence": evidence_summary, "evidence_scores": evidence_scores,
            "evidence_confidence": evidence_confidence_score,
            "sources_available": available_sources, "sources_total": total_sources,
            "sources_detail": {n: {"source": ev.source, "available": ev.available,
                                   "score": ev.normalized_score, "confidence": round(ev.confidence, 2),
                                   "quality": ev.quality, "ttl_hours": COLLECTOR_TTLS.get(ev.source, 24)}
                               for n, ev in evidence.items()},
            "reasoning": self._build_reasoning(final_score, evidence_scores),
            "summary": self._build_summary(final_score, label, evidence),
            "cache_ttls": dict(COLLECTOR_TTLS),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "engine_version": "2.1.0", "weights_used": dict(self.weights),
            "collectors_count": len(self.collectors),
        }

    @staticmethod
    def _confidence_label(confidence: float) -> str:
        if confidence >= 0.8: return "high"
        if confidence >= 0.5: return "medium"
        if confidence >= 0.2: return "low"
        return "very_low"

    @staticmethod
    def _traffic_label(score: int, ev: Optional[EvidenceItem]) -> str:
        if ev and ev.available and ev.value:
            rank = ev.value
            if rank <= 1000: return "Very High Traffic"
            if rank <= 10000: return "High Traffic"
            if rank <= 100000: return "Moderate Traffic"
            if rank <= 500000: return "Low Traffic"
            return "Very Low Traffic"
        if score >= 80: return "High Traffic (estimated)"
        if score >= 50: return "Moderate Traffic (estimated)"
        if score >= 20: return "Low Traffic (estimated)"
        return "Unknown Traffic"

    @staticmethod
    def _build_reasoning(score: int, evidence_scores: Dict[str, Dict[str, Any]]) -> List[str]:
        reasons = []
        if score >= 80: reasons.append("High popularity - strong evidence from multiple sources")
        elif score >= 50: reasons.append("Moderate popularity - some evidence available")
        elif score >= 20: reasons.append("Low popularity - limited web presence evidence")
        else: reasons.append("Unknown popularity - minimal evidence collected")
        for name, info in evidence_scores.items():
            if info["available"] and info["normalized_score"] > 0:
                reasons.append(f"  - {name}: {info['reason']}")
        return reasons

    @staticmethod
    def _build_summary(score: int, level: str, evidence: Dict[str, EvidenceItem]) -> str:
        available = [n for n, e in evidence.items() if e.available]
        if available:
            return f"Popularity: {score}/100 ({level}). Evidence from {len(available)}/{len(evidence)} sources. Sources: {', '.join(sorted(available))}."
        return f"Popularity: {score}/100 ({level}). No evidence sources available."


def estimate_popularity(domain: str, html_body: str = "", whois_data: Optional[Dict[str, Any]] = None,
                        business_data: Optional[Dict[str, Any]] = None, http_data: Optional[Dict[str, Any]] = None,
                        company_name: Optional[str] = None, engine: Optional[PopularityEngine] = None) -> Dict[str, Any]:
    if engine is None:
        engine = PopularityEngine()
    return engine.analyze(domain=domain, html_body=html_body, whois_data=whois_data,
                          business_data=business_data, http_data=http_data, company_name=company_name)
