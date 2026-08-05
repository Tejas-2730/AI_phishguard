# syntax=docker/dockerfile:1
# ===================================================================
# PhishGuard – Backend API image
#   docker build -t phishguard-backend .
# ===================================================================

# ── Stage 1: builder — install Python deps into a virtualenv ──
FROM python:3.11-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc g++ libpq-dev libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
    && . /opt/venv/bin/activate \
    && pip install --upgrade pip \
    && pip install -r requirements.txt

# ── Stage 2: runtime — minimal, non-root ──
FROM python:3.11-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_HOME=/app

# libpq5: psycopg2 runtime; libgomp1: XGBoost/lightgbm runtime; curl: healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpq5 libgomp1 curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid appuser --shell /usr/sbin/nologin --create-home appuser

WORKDIR $APP_HOME

COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appuser . .

RUN mkdir -p /app/models /app/data /app/logs /app/uploads /app/reports \
    && chown -R appuser:appuser /app

USER appuser
EXPOSE 8000

# Readiness starts only once the app is up; models preload may add latency,
# hence the generous start-period.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/health || exit 1

# Migrations run before the server starts (kept from the original image; in
# production a dedicated migration job is preferred — see DEPLOYMENT_GUIDE).
CMD ["sh", "-c", "alembic -c alembic/alembic.ini upgrade head && uvicorn main:app --host 0.0.0.0 --port 8000 --workers 4"]
