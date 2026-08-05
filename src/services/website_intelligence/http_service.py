from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import time

import logging
import time

from src.services.intelligence_v2.http_client import IntelligenceHttpClient
from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager


class TitleParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs):
        if tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag: str):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str):
        if self.in_title:
            clean = data.strip()
            if clean:
                self.parts.append(clean)

    def title(self) -> str | None:
        value = " ".join(part.strip() for part in self.parts if part.strip())
        return value or None


@dataclass(slots=True)
class HTTPResult:
    status_code: int | None = None
    final_url: str | None = None
    redirect_count: int = 0
    response_time_ms: float | None = None
    content_type: str | None = None
    server: str | None = None
    x_powered_by: str | None = None
    page_title: str | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_text: str | None = None
    error: str | None = None
    status: str = "success"
    message: str = "OK"


logger = logging.getLogger(__name__)

class HTTPService:
    """HTTP fetcher using shared IntelligenceHttpClient for connection pooling & retry."""

    def __init__(self) -> None:
        self._http = IntelligenceHttpClient.get_instance()
        self._cache = IntelligenceCacheManager()

    def fetch(self, url: str) -> HTTPResult:
        # Check in-memory cache first
        cached_data = self._cache.get("http", url)
        if cached_data is not None:
            return self._dict_to_result(cached_data)

        start_time = time.perf_counter()

        try:
            response = self._http.get_sync(
                url,
                timeout=12,
                source="http_service",
            )
            if response is None:
                raise RuntimeError("HTTP request returned None")

            response_time_ms = round((time.perf_counter() - start_time) * 1000, 2)

            content_type = response.headers.get("Content-Type", "")

            page_title = (
                self._extract_title(response.text)
                if self._is_html(content_type)
                else None
            )

            res = HTTPResult(
                status_code=response.status_code,
                final_url=str(response.url),
                redirect_count=len(response.history),
                response_time_ms=response_time_ms,
                content_type=content_type,
                server=response.headers.get("Server"),
                x_powered_by=response.headers.get("X-Powered-By"),
                page_title=page_title,
                response_headers={
                    str(k): str(v)
                    for k, v in response.headers.items()
                },
                response_text=response.text if self._is_html(content_type) else None,
            )

        except Exception as exc:
            response_time_ms = round((time.perf_counter() - start_time) * 1000, 2)
            logger.warning("HTTP fetch failed for %s: %s", url[:80], exc)
            res = HTTPResult(
                final_url=url,
                redirect_count=0,
                response_time_ms=response_time_ms,
                error=str(exc),
            )

        # Cache the result (30 min TTL)
        try:
            self._cache.set("http", url, self._result_to_dict(res), ttl_hours=0.5)
        except Exception as e:
            logger.warning("Failed to save HTTP to cache: %s", e)

        return res

    @staticmethod
    def _dict_to_result(d: dict) -> HTTPResult:
        return HTTPResult(
            status_code=d.get("status_code"),
            final_url=d.get("final_url"),
            redirect_count=d.get("redirect_count", 0),
            response_time_ms=d.get("response_time_ms"),
            content_type=d.get("content_type"),
            server=d.get("server"),
            x_powered_by=d.get("x_powered_by"),
            page_title=d.get("page_title"),
            response_headers=d.get("response_headers", {}),
            response_text=d.get("response_text"),
            error=d.get("error")
        )

    @staticmethod
    def _result_to_dict(res: HTTPResult) -> dict:
        return {
            "status_code": res.status_code,
            "final_url": res.final_url,
            "redirect_count": res.redirect_count,
            "response_time_ms": res.response_time_ms,
            "content_type": res.content_type,
            "server": res.server,
            "x_powered_by": res.x_powered_by,
            "page_title": res.page_title,
            "response_headers": res.response_headers,
            "response_text": res.response_text,
            "error": res.error
        }

    @staticmethod
    def _is_html(content_type: str | None) -> bool:
        return bool(content_type and "html" in content_type.lower())

    @staticmethod
    def _extract_title(html: str) -> str | None:
        parser = TitleParser()
        try:
            parser.feed(html)
        except Exception:
            return None

        title = parser.title()

        if not title:
            return None

        # Remove extra whitespace/newlines
        title = " ".join(title.split())

        # Remove duplicate separators
        title = title.replace(" | | ", " | ")
        title = title.replace(" · · ", " · ")

        # Limit title length
        if len(title) > 100:
            title = title[:100].rstrip() + "..."

        return title