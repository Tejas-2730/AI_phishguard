"""
PhishGuard – FastAPI Application
===================================
Application factory with full middleware stack, router registration,
lifespan events, and global exception handlers.

Entry point:
    uvicorn main:app --host 0.0.0.0 --port 8000 --workers 4

Or via gunicorn (production):
    gunicorn main:app -k uvicorn.workers.UvicornWorker -w 4 -b 0.0.0.0:8000
"""

from __future__ import annotations

try:
    import tensorflow as tf
except ImportError:
    pass

import sys
from pathlib import Path
project_root = str(Path(__file__).resolve().parents[1])
# Do not add system root (/) to sys.path as it causes package resolution conflicts inside the container
if project_root != "/" and project_root not in sys.path:
    sys.path.insert(0, project_root)

import time
from contextlib import asynccontextmanager
from typing import Any

import structlog
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from prometheus_fastapi_instrumentator import Instrumentator

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger

settings = get_settings()
configure_logging(log_level=settings.LOG_LEVEL, log_format=settings.LOG_FORMAT)
logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown)
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager.

    Startup:
      - Verify database connectivity
      - Load ML models into memory (warm up inference)
      - Seed default roles if not present

    Shutdown:
      - Close database connection pool
      - Flush logs
    """
    logger.info("PhishGuard API starting up", version=settings.APP_VERSION, env=settings.ENVIRONMENT)

    # Verify database connection and create missing tables
    from app.db.session import engine
    from app.db.base import Base
    from sqlalchemy import text
    try:
        async with engine.begin() as conn:
            await conn.execute(text("SELECT 1"))
            await conn.run_sync(Base.metadata.create_all)
        logger.info("Database connection verified and schemas initialized")
    except Exception as exc:
        logger.error("Database connection failed", error=str(exc))
        raise

    # Pre-load ML models into module-level cache (avoids cold-start on first request)
    try:
        from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService
        EnsemblePredictionService.preload_models()
        logger.info("ML models loaded into memory")
    except Exception as exc:
        logger.warning("ML model preload skipped", reason=str(exc))

    logger.info("PhishGuard API ready")
    yield

    # Shutdown
    logger.info("PhishGuard API shutting down")
    await engine.dispose()
    from app.core.rate_limiter import close_rate_limiter
    await close_rate_limiter()
    from app.core.cache import close_cache
    await close_cache()
    logger.info("Database pool and cache connections closed")


# ---------------------------------------------------------------------------
# Rate Limiting
# ---------------------------------------------------------------------------
# Redis-backed distributed limiter (fixed-window, INCR/EXPIRE) with an
# automatic per-process in-memory fallback when Redis is unreachable. State
# is shared across all workers when Redis is available.

from app.core.rate_limiter import get_rate_limiter

_rate_limiter = get_rate_limiter()


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=settings.DESCRIPTION,
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------
    # Middleware (order matters: outermost executes first on request,
    # last on response)
    # ------------------------------------------------------------------

    # 1. GZip compression (outermost – compresses everything below)
    app.add_middleware(GZipMiddleware, minimum_size=1000)

    # 1b. Security headers on every response (defense in depth for direct
    #     API exposure; nginx adds the same headers when served through it)
    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), interest-cohort=()",
        )
        # Cross-Origin isolation headers (Phase 3 hardening)
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if settings.is_production:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response

    # 1d. Request body size cap (defence against oversized-payload DoS).
    #     The hard cap is enforced on the declared Content-Length header; a
    #     full streaming cap is enforced by the reverse proxy (nginx client_max_body_size).
    MAX_BODY_SIZE_BYTES = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    @app.middleware("http")
    async def body_size_limit_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if (
            content_length
            and content_length.isdigit()
            and int(content_length) > MAX_BODY_SIZE_BYTES
        ):
            return JSONResponse(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                content={"detail": "Request body too large"},
            )
        return await call_next(request)

    # 1c. Host header validation (prevents DNS-rebinding / host-header injection)
    if settings.TRUSTED_HOSTS:
        app.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=settings.TRUSTED_HOSTS,
        )

    # 2. CORS
    # Note: When allow_credentials=True, cannot use wildcard ["*"] for methods/headers
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(set(
            [str(origin) for origin in settings.CORS_ORIGINS] +
            [str(origin).replace("localhost", "127.0.0.1") for origin in settings.CORS_ORIGINS if "localhost" in str(origin)]
        )),
        allow_credentials=settings.CORS_ALLOW_CREDENTIALS,
        allow_methods=settings.CORS_ALLOW_METHODS,
        allow_headers=settings.CORS_ALLOW_HEADERS,
        expose_headers=["X-Request-ID", "X-Response-Time"],
        max_age=3600,
    )

    # 3. Request ID + timing middleware
    @app.middleware("http")
    async def request_context_middleware(request: Request, call_next):
        import uuid
        request_id = str(uuid.uuid4())[:8]
        start_time = time.monotonic()

        # Bind request_id to structlog context for this request
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
        )

        client_ip = request.client.host if request.client else "unknown"
        if request.url.path.startswith("/api/v1") and not request.url.path.startswith("/api/v1/admin/health"):
            if not await _rate_limiter.is_allowed(client_ip):
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Too many requests. Please try again later."}
                )

        response = await call_next(request)

        elapsed_ms = (time.monotonic() - start_time) * 1000
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Response-Time"] = f"{elapsed_ms:.1f}ms"

        logger.info(
            "request handled",
            status_code=response.status_code,
            duration_ms=round(elapsed_ms, 1),
        )
        return response

    # ------------------------------------------------------------------
    # Prometheus metrics
    # ------------------------------------------------------------------
    Instrumentator(
        should_group_status_codes=True,
        should_ignore_untemplated=True,
        should_respect_env_var=True,
        env_var_name="ENABLE_METRICS",
    ).instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)

        # ------------------------------------------------------------------
    # Exception handlers
    # ------------------------------------------------------------------

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        def _sanitise(error: Any) -> Any:
            # Pydantic v2 embeds the raw exception (e.g. ValueError) in
            # ctx.error, which is not JSON-serialisable. Convert it to text
            # so validation errors always serialise cleanly.
            ctx = error.get("ctx") if isinstance(error, dict) else None
            if ctx and isinstance(ctx.get("error"), Exception):
                error = {**error, "ctx": {**ctx, "error": str(ctx["error"])}}
            return error

        clean_errors = [_sanitise(e) for e in exc.errors()]
        logger.warning("Validation error", errors=clean_errors)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "detail": "Request validation failed",
                "errors": clean_errors,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception("Unhandled exception", error=str(exc))
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    # ------------------------------------------------------------------
    # API routers
    # ------------------------------------------------------------------
    from app.api.v1 import router as api_v1_router
    app.include_router(api_v1_router, prefix="/api/v1")

    # Health check (outside /api prefix for load balancer probes)
    @app.get("/health", include_in_schema=False)
    async def health_check() -> dict[str, Any]:
        from app.db.session import engine
        from sqlalchemy import text
        try:
            async with engine.begin() as conn:
                await conn.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            db_ok = False

        return {
            "status": "healthy" if db_ok else "degraded",
            "version": settings.APP_VERSION,
            "database": "connected" if db_ok else "disconnected",
        }

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {
            "name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "docs": "/docs",
        }

    return app


app = create_app()
